"""An AWS account on this computer, to attack without hurting anybody.

moto plays the AWS services, and AWS's own Lambda image runs the alarm. Two things are written
here because moto doesn't have them: CloudTrail records that EventBridge passes on to the rules,
and policies with conditions.
"""

import io
import json
import os
import re
import socket
import subprocess
import tempfile
import threading
import time
import urllib.request
import zipfile
from datetime import datetime, timezone
from fnmatch import fnmatchcase

import boto3
from botocore.exceptions import ClientError
from moto.backends import get_backend
from moto.core.parse import PROTOCOL_PARSERS
from moto.core.request import Request, determine_request_protocol
from moto.core.routing import get_service_router
from moto.core.utils import get_service_model
from moto.events.models import EventPattern
from moto.iam.access_control import PermissionResult
from moto.moto_server.werkzeug_app import DomainDispatcherApplication, create_backend_app
from moto.s3.models import FakeBucket
from werkzeug.serving import WSGIRequestHandler, make_server
from werkzeug.test import run_wsgi_app

ACCOUNT = "123456789012"
REGION = "us-east-1"
IMAGE = "public.ecr.aws/lambda/nodejs:24@sha256:5f161369102f24d3b088ca52e8e83eeee55e701080ee91af858b4cb2f762b6ef"

READ_ONLY = re.compile(r"Get|List|Describe|Head|Sign$|Verify")
DATA_EVENTS = {"Publish", "Invoke", "GetObject", "PutObject", "DeleteObject"}

# moto reads bucket policies without their conditions. _is_refused reads them whole.
FakeBucket.get_permission = lambda *_: PermissionResult.NEUTRAL

# AWS answers long lists in pages. Here every page has one entry, so nobody can forget to turn it.
os.environ["MOTO_S3_DEFAULT_MAX_KEYS"] = "1"


class SimulatedAws:
    def __init__(self):
        self.calls = []  # every call to AWS: who, what, on which resource
        self.untold = []  # CloudTrail records that EventBridge hasn't passed on yet
        self.mails = []  # what arrived at the address that subscribed
        self.runs = 0  # how often the alarm ran
        self.errors = []  # and what it said when it failed
        self.tell_at_once = False  # look right after every single call, in the middle of a deploy
        self.unreadable = set()  # functions that the alarm gets an error for
        self._app = DomainDispatcherApplication(create_backend_app)
        self._one_at_a_time = threading.RLock()
        self._container = None

    # The server that Terraform, the signer, the alarm and the attacker all talk to.

    def __enter__(self):
        self._server = make_server("127.0.0.1", 0, self._handle, threaded=True, request_handler=QuietHandler)
        self.url = f"http://127.0.0.1:{self._server.server_port}"
        threading.Thread(target=self._server.serve_forever, daemon=True).start()
        return self

    def __exit__(self, *_):
        self._stop_container()
        self._server.shutdown()
        self._server.server_close()

    def client(self, who, service):
        return boto3.client(
            service, REGION, endpoint_url=self.url, aws_access_key_id=who, aws_secret_access_key="simulated"
        )

    def environment(self, who):
        """Variables for a program that should talk to this account and to no other."""
        return {
            "AWS_ENDPOINT_URL": self.url,
            "AWS_ACCESS_KEY_ID": who,
            "AWS_SECRET_ACCESS_KEY": "simulated",
            "AWS_REGION": REGION,
            "AWS_DEFAULT_REGION": REGION,
            "AWS_CONFIG_FILE": os.devnull,
            "AWS_SHARED_CREDENTIALS_FILE": os.devnull,
            "AWS_EC2_METADATA_DISABLED": "true",
        }

    def _handle(self, environ, start_response):
        request = Request(environ)
        body = request.get_data()
        environ["wsgi.input"] = io.BytesIO(body)
        environ["CONTENT_LENGTH"] = str(len(body))

        call = Call.read(request)
        for part in ("PATH_INFO", "RAW_URI"):  # moto can't read 123456789012:function:name, so shorten it
            environ[part] = re.sub(rf"/{ACCOUNT}(:|%3A)function(:|%3A)", "/", environ[part])
        self.calls.append((call.who, call.permission, call.resource))
        try:
            answer, line, headers = run_wsgi_app(refuse if self._is_refused(call) else self._app, environ, buffered=True)
        except NotImplementedError:  # moto doesn't have every new call. CloudTrail does.
            answer, line, headers = run_wsgi_app(refuse, environ, buffered=True)
        content, status = b"".join(answer), int(line.split()[0])
        if call.who == "alarm" and call.service == "lambda" and status == 200:
            content = as_the_alarm_sees_it(content, call.parameters.get("Marker"))
            headers["Content-Length"] = str(len(content))

        if call.operation == "UpdateFunctionConfiguration" and status == 200 and call.parameters.get("KMSKeyArn"):
            function = get_backend("lambda")[ACCOUNT][REGION].get_function(call.parameters["FunctionName"])
            function.kms_key_arn = call.parameters["KMSKeyArn"]  # moto forgets it
        if call.operation == "Publish" and status == 200:
            self._mail(call.parameters["TopicArn"], call.parameters["Message"])
        if not call.is_read_only:
            self.untold.append(call.record(status, content))
            if self.tell_at_once and call.who != "alarm":
                self.tell()
        start_response(line, list(headers))
        return [content]

    def _is_refused(self, call):
        """Everybody here may do everything, except for what a bucket or a key refuses."""
        if call.who == "visitor" or (call.who == "alarm" and call.parameters.get("FunctionName") in self.unreadable):
            return True
        names = {"*", f"arn:aws:iam::{ACCOUNT}:root", call.role}
        facts = {
            "aws:principalarn": call.role,
            "aws:securetransport": "true",
            "kms:signingalgorithm": call.parameters.get("SigningAlgorithm"),
        }
        bucket = get_backend("s3")[ACCOUNT]["aws"].buckets.get(call.parameters.get("Bucket"))
        if call.service == "s3" and bucket and bucket.policy:
            return has_statement(bucket.policy, "Deny", call.permission, call.resource, names, facts)
        key = get_backend("kms")[ACCOUNT][REGION].keys.get((call.parameters.get("KeyId") or "").split("/")[-1])
        if call.service == "kms" and key:
            return not has_statement(key.policy, "Allow", call.permission, call.resource, names, facts)
        return False

    # EventBridge: passes on what CloudTrail recorded, and keeps the schedule.

    def tell(self):
        """Hands every new record to the rules that ask for it."""
        with self._one_at_a_time:
            runs, errors = self.runs, len(self.errors)
            while self.untold:
                record = self.untold.pop(0)
                self._run_rules(
                    lambda rule: "EventPattern" in rule
                    and EventPattern.load(rule["EventPattern"]).matches_event(event_with(record)),
                    event_with(record),
                )
            self._watch_metrics(Errors=len(self.errors) - errors if self.runs > runs else None)

    def an_hour_passes(self):
        with self._one_at_a_time:
            runs, errors = self.runs, len(self.errors)
            self._run_rules(lambda rule: "ScheduleExpression" in rule, {"detail-type": "Scheduled Event"})
            self._watch_metrics(
                Invocations=self.runs - runs or None, Errors=len(self.errors) - errors if self.runs > runs else None
            )

    def _run_rules(self, applies, event):
        events = self.client("eventbridge", "events")
        for rule in events.list_rules()["Rules"]:
            if rule["State"] == "ENABLED" and applies(rule):
                for target in events.list_targets_by_rule(Rule=rule["Name"])["Targets"]:
                    self._hand_over(rule, target, event)

    def _hand_over(self, rule, target, event):
        if ":function:" in target["Arn"]:
            try:
                policy = self.client("eventbridge", "lambda").get_policy(FunctionName=target["Arn"])["Policy"]
            except ClientError:
                return  # the function is gone, or nobody may start it
            source = {"aws:sourcearn": rule["Arn"]}
            if has_statement(policy, "Allow", "lambda:InvokeFunction", target["Arn"], {"events.amazonaws.com"}, source):
                self._run_alarm(target["Arn"], event)
        else:
            text = target["InputTransformer"]["InputTemplate"]
            for name, path in target["InputTransformer"]["InputPathsMap"].items():
                text = text.replace(f"<{name}>", str(find(event, path)))
            self._mail_from("events.amazonaws.com", rule["Arn"], target["Arn"], json.loads(text))

    # CloudWatch: rings if a number is out of bounds. For a function that didn't run there is no number.

    def _watch_metrics(self, **metrics):
        for alarm in self.client("cloudwatch", "cloudwatch").describe_alarms()["MetricAlarms"]:
            if alarm["MetricName"] not in metrics:
                continue
            value, limit = metrics[alarm["MetricName"]], alarm["Threshold"]
            if value is None:
                is_out = alarm.get("TreatMissingData") == "breaching"
            else:
                is_out = value < limit if alarm["ComparisonOperator"] == "LessThanThreshold" else value > limit
            if is_out and alarm["ActionsEnabled"]:
                for topic in alarm["AlarmActions"]:
                    self._mail_from("cloudwatch.amazonaws.com", alarm["AlarmArn"], topic, alarm["AlarmDescription"])

    # SNS: mails, if there is an address.

    def _mail_from(self, service, source, topic, text):
        policy = self.client("sns", "sns").get_topic_attributes(TopicArn=topic)["Attributes"]["Policy"]
        if has_statement(policy, "Allow", "sns:Publish", topic, {service}, {"aws:sourcearn": source}):
            self._mail(topic, text)

    def _mail(self, topic, text):
        if self.client("sns", "sns").list_subscriptions_by_topic(TopicArn=topic)["Subscriptions"]:
            self.mails.append(text)

    # Lambda: runs the alarm the way it is deployed right now.

    def _run_alarm(self, arn, event):
        function = get_backend("lambda")[ACCOUNT][REGION].get_function(arn)
        variables = function.environment_vars
        deployed = (function.code_sha_256, function.handler, tuple(sorted(variables.items())))
        if self._container is None or self._container.deployed != deployed:
            self._stop_container()
            environment = {**variables, **self.environment("alarm")}
            self._container = Container(function.code_bytes, function.handler, environment, deployed)
        self.runs += 1
        answer = self._container.invoke(event)
        if isinstance(answer, dict) and "errorMessage" in answer:
            self.errors.append(answer["errorMessage"])

    def _stop_container(self):
        if self._container:
            self._container.stop()
        self._container = None


class Call:
    """One request to AWS, read the way AWS reads it."""

    @staticmethod
    def read(request):
        scope = re.search(r"Credential=([^/]+)/\d+/[^/]+/([^/]+)/", request.headers.get("Authorization", ""))
        if not scope:
            raise ValueError(f"an unsigned request: {request.method} {request.path}")
        call = Call()
        call.who, call.service = scope.groups()
        name = {"monitoring": "cloudwatch"}.get(call.service, call.service)
        operation, in_path = get_service_router(name).match(request)
        parser = PROTOCOL_PARSERS[determine_request_protocol(get_service_model(name), request)](operation)
        call.operation = operation.name
        call.parameters = parser.parse(
            {
                "method": request.method,
                "values": request.values,
                "headers": request.headers,
                "body": request.get_data(),
                "url_path": request.path,
                "url_params": in_path,
            }
        )
        call.version = request.path.split("/")[1].replace("-", "") if call.service == "lambda" else ""
        return call

    @property
    def role(self):
        return f"arn:aws:iam::{ACCOUNT}:role/{self.who}"

    @property
    def is_read_only(self):
        return bool(READ_ONLY.match(self.operation))

    @property
    def permission(self):
        """The name of the permission that this call needs."""
        names = {"ListObjectVersions": "ListBucketVersions"}
        if self.parameters.get("VersionId"):
            names |= {"GetObject": "GetObjectVersion", "DeleteObject": "DeleteObjectVersion"}
        return f"{self.service}:{names.get(self.operation, self.operation)}"

    @property
    def resource(self):
        of = self.parameters.get
        if of("Bucket"):
            return f"arn:aws:s3:::{of('Bucket')}" + (f"/{of('Key')}" if of("Key") else "")
        if of("FunctionName") and not of("FunctionName").startswith("arn:"):
            return f"arn:aws:lambda:{REGION}:{ACCOUNT}:function:{of('FunctionName')}"
        return of("FunctionName") or of("TopicArn") or of("KeyId") or "*"

    def record(self, status, content):
        """What CloudTrail writes down. The shape comes from real records: the name of a Lambda call
        ends in a date, and neither the code nor the variables of a function are in there. AWS calls
        readOnly and managementEvent optional, so they are left out and no rule may count on them."""
        name = self.operation + self.version
        if self.operation in ("UpdateFunctionCode", "UpdateFunctionConfiguration"):
            name += "v2"
        parameters = {("BucketName" if key == "Bucket" else key): value for key, value in self.parameters.items()}
        answer = json.loads(content) if self.service == "lambda" and status < 300 and content else None
        record = {
            "eventSource": f"{self.service}.amazonaws.com",
            "eventName": name,
            "eventTime": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "awsRegion": REGION,
            "sourceIPAddress": "198.51.100.7",
            "userIdentity": {"type": "AssumedRole", "arn": f"arn:aws:sts::{ACCOUNT}:assumed-role/{self.who}/session"},
            "requestParameters": camel_case(parameters) or None,
            "responseElements": camel_case(answer),
            "eventCategory": "Data" if self.operation in DATA_EVENTS else "Management",
        }
        if status >= 400:
            record["errorCode"] = "AccessDenied"
        return record


class Container:
    """AWS's image for Node.js functions, reachable from this computer only."""

    def __init__(self, code, handler, environment, deployed):
        self.deployed = deployed
        self._folder = tempfile.TemporaryDirectory()
        zipfile.ZipFile(io.BytesIO(code)).extractall(self._folder.name)
        os.chmod(self._folder.name, 0o755)
        self._port, runtime_port = free_port(), free_port()
        variables = [part for name in environment for part in ("--env", name)]
        self._id = subprocess.run(
            [
                *("docker", "run", "--detach", "--rm", "--network", "host"),
                *("--volume", f"{self._folder.name}:/var/task:ro", *variables),
                *("--entrypoint", "/usr/local/bin/aws-lambda-rie", IMAGE),
                *("--runtime-interface-emulator-address", f"127.0.0.1:{self._port}"),
                *("--runtime-api-address", f"127.0.0.1:{runtime_port}"),
                *("/var/runtime/bootstrap", handler),
            ],
            env={**os.environ, **environment},
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()

    def invoke(self, event):
        url = f"http://127.0.0.1:{self._port}/2015-03-31/functions/function/invocations"
        for _ in range(100):
            try:
                with urllib.request.urlopen(url, json.dumps(event).encode(), timeout=60) as answer:
                    return json.loads(answer.read() or "null")
            except (ConnectionError, urllib.error.URLError):
                time.sleep(0.1)
        raise TimeoutError("the Lambda image didn't start")

    def stop(self):
        subprocess.run(["docker", "kill", self._id], check=False, capture_output=True)
        self._folder.cleanup()


class QuietHandler(WSGIRequestHandler):
    def log(self, *_):
        pass


def event_with(record):
    return {"detail-type": "AWS API Call via CloudTrail", "account": ACCOUNT, "region": REGION, "detail": record}


def camel_case(value):
    if isinstance(value, dict):
        hidden = {"ZipFile": None, "Environment": {}}
        return {
            key[:1].lower() + key[1:]: hidden.get(key, camel_case(content))
            for key, content in value.items()
            if key != "ZipFile"
        }
    if isinstance(value, (list, tuple)):
        return [camel_case(item) for item in value]
    return value if isinstance(value, (str, int, float, bool, type(None))) else str(value)


def refuse(environ, start_response):
    start_response("403 Forbidden", [("x-amzn-errortype", "AccessDenied")])
    error = "<Error><Code>AccessDenied</Code></Error>"
    in_xml = {"s3": error, "sns": f"<ErrorResponse>{error}</ErrorResponse>"}
    service = environ["HTTP_AUTHORIZATION"].split("/")[3]
    return [in_xml.get(service, '{"__type": "AccessDenied"}').encode()]


def as_the_alarm_sees_it(content, marker):
    """Two things that Lambda does and moto doesn't: it answers in pages, and it can't show variables
    that are encrypted with a key which the caller may not use."""
    [(name, entries)] = json.loads(content).items()
    for entry in entries:
        if entry.get("KMSKeyArn"):
            entry["Environment"] = {"Error": {"ErrorCode": "AccessDeniedException", "Message": "Lambda was unable to decrypt"}}
    start = int(marker or 0)
    page = {name: entries[start : start + 1]}
    if start + 1 < len(entries):
        page["NextMarker"] = str(start + 1)
    return json.dumps(page).encode()


def has_statement(policy, effect, action, resource, names=(), facts=None):
    """Reads a policy: is there a statement with this effect that fits the call, conditions included?"""
    is_met = {
        "ArnEquals": lambda fact, values: fact in values,
        "ArnLike": lambda fact, values: fact in values,
        "ArnNotEquals": lambda fact, values: fact not in values,
        "Bool": lambda fact, values: fact in values,
        "StringEquals": lambda fact, values: fact in values,
    }

    def fits(statement):
        principal = statement.get("Principal", {})
        principals = {principal} if isinstance(principal, str) else {n for v in principal.values() for n in as_list(v)}
        return (
            statement["Effect"] == effect
            and (not names or principals & set(names))
            and any(fnmatchcase(action.lower(), pattern.lower()) for pattern in as_list(statement["Action"]))
            and any(fnmatchcase(resource, pattern) for pattern in as_list(statement["Resource"]))
            and all(
                is_met[test](facts[fact.lower()], as_list(values))
                for test, condition in statement.get("Condition", {}).items()
                for fact, values in condition.items()
            )
        )

    document = policy if isinstance(policy, dict) else json.loads(policy)
    return any(fits(statement) for statement in document["Statement"])


def as_list(value):
    return value if isinstance(value, list) else [value]


def find(event, path):
    for key in path.removeprefix("$.").split("."):
        event = event[key]
    return event


def free_port():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]
