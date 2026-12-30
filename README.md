# AWS tamper alarm

Mails you when an AWS Lambda function runs something you didn't ship.

Terraform won't tell you. If somebody swaps the code of a function behind its back, `terraform plan` says "No changes. Your infrastructure matches the configuration." The usual `source_code_hash` compares your build with the last one Terraform deployed, not with what is running. The [documentation](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/lambda_function) says so too. `terraform plan -refresh-only` does show it, if somebody thinks of running that.

So here you sign every release before you deploy it. A function in your account compares that with what runs, a few minutes after every change and once an hour anyway. Whoever steals the key that deploys can change almost everything, but can't sign.

## What I tried

[`test/attacks.py`](test/attacks.py) sets up a small shop in a simulated AWS account and plays Mallory, who has stolen the key that deploys. Every attack gets its own copy of the account, and the test checks which mails arrive.

| Mallory | What happens |
|---|---|
| Swaps the code of a function, for everybody or for 5% of the traffic | The alarm mails |
| Swaps the code and puts it back seconds later | The alarm mails |
| Goes back to an old version with a known hole | The alarm mails |
| Changes a variable, a layer, the role, the handler or the runtime | The alarm mails |
| Adds, deletes or recreates a function | The alarm mails |
| Forges a release, or passes off an old one as new | The alarm mails |
| Signs, writes or deletes a release | AWS refuses |
| Hides a change in your next deploy | The signer refuses |
| Changes the alarm: its code, schedule, permissions or mail address | The guard mails |
| Goes for the key or the role that signs | The guard mails |
| Stops, redirects or blinds the CloudTrail trail | The guard mails |
| Turns off the guard | The alarm mails |
| Keeps the alarm from running, or makes it fail | CloudWatch mails |

It also has to stay silent when nothing is wrong. Deploys, rollbacks, new functions and deleted ones are checked after every single call that Terraform makes.

## How it works

**The signer** reads your Terraform plan and the zip files it is about to deploy. For every function it writes down the code, handler, runtime, role, layers and variables. That comes from your build, never from what is running. A key in KMS signs the list, and only one role may use that key. The release goes into an S3 bucket that keeps it for a year, and lifting that protection rings the guard.

**The alarm** runs when CloudTrail records a change to a function, and once an hour. It checks the signature, then every version and alias of every function, because anybody who may call a function may call its old versions too. It can look and it can mail. It can't change anything it watches.

**The guard** mails you when somebody changes the alarm, the key or role that signs, or the trail. It's one event rule and one mail topic, without any code, so nothing that breaks the alarm breaks the guard. The alarm in turn reports changes to the guard. Two CloudWatch alarms ring if the alarm hasn't run or ran into an error.

AWS can check signatures on Lambda code itself, and it's worth turning on. It can stop unsigned code and layers at the next deploy, but it doesn't look at variables or roles, or at a step back to an old version.

## Install it

You need Terraform with version 6.27 or newer of the AWS provider, Node.js 22.12 or newer, version 2 of the AWS CLI, and a CloudTrail trail that records management events. The key costs $1 a month and the rest is cents.

In the folder with your Terraform files:

```bash
git clone https://github.com/APexBlockchainDevelopments/aws-tamper-alarm
cd aws-tamper-alarm
npm ci --ignore-scripts
npm run build    # prints the CodeSha256 that AWS should show for the alarm
cd ..
```

Add this to them:

```hcl
module "tamper_alarm" {
  source = "./aws-tamper-alarm/infra"

  email           = "security@example.com"
  watch_prefix    = "shop-"                 # the functions to watch start with this
  signer_role_arn = aws_iam_role.signer.arn # not the role that deploys
}

resource "aws_iam_role_policy" "signer" {
  name   = "sign-releases"
  role   = aws_iam_role.signer.id
  policy = module.tamper_alarm.signer_policy
}

output "signer" {
  value = module.tamper_alarm.signer
}
```

Apply that, then sign what you have now. `signer` is your AWS profile for the role that signs:

```bash
terraform init
terraform apply
terraform output -json signer > tamper-alarm.json    # nothing secret in there
terraform show -json |
  AWS_PROFILE=signer node aws-tamper-alarm/dist/src/sign.js tamper-alarm.json
```

From then on, sign every plan before you apply it:

```bash
terraform plan -out=tfplan
terraform show -json tfplan |
  AWS_PROFILE=signer node aws-tamper-alarm/dist/src/sign.js tamper-alarm.json
terraform apply tfplan
```

What to know:

- **Keep the two roles apart.** If the role that deploys can also sign, or assume the role that signs, or pass it to a service, stealing it is enough. The [shop](test/shop/main.tf) has an example for GitHub Actions.
- **Expect dozens of mails while you install it.** The guard can't tell you from somebody else, so every change to the alarm rings it. To test it later, turn the rule `tamper-alarm-schedule` off and on again.
- **Confirm the two mails from AWS on the command line,** with `aws sns confirm-subscription` and `--authenticate-on-unsubscribe true`. If you click the link instead, anybody who gets hold of one of the mails can unsubscribe you.
- **Sign right before you apply.** The builds that a release replaces may stay in use for an hour. If your deploys take longer, use `--grace` with the number of minutes.
- **If the signer says "Look at this first",** somebody changed a function or a release behind your back. Once you know what it was, `--reviewed` signs anyway.
- **If the variables of a function are encrypted with your own key,** give the role `tamper-alarm` the right to decrypt with it (`kms:Decrypt`). Otherwise the alarm reports that it can't read them.

## What it doesn't see

- **Anything but code and those five settings.** It doesn't notice who may call a function, what triggers it, which network it's in, or what its role may do.
- **Somebody with full rights who knows it's there.** CloudTrail takes about five minutes to report a call. Whoever turns off all three rules and both CloudWatch alarms within that time isn't reported. Against that, it would have to run in a second account.
- **A bad build.** What the role that signs has signed, the alarm trusts.
- **Variables that were changed and put back within minutes.** CloudTrail leaves them out of its records. Swapped code is in there, so that is noticed.
- **A new function, if CloudTrail was off when somebody added it.** The hourly check only looks at functions that were signed before.
- **Container images, code that is deployed from S3, and other regions.** The signer says so and refuses, or tells you what isn't covered.
- **Changes to the two roles, if you aren't in us-east-1.** CloudTrail records those only there. If the alarm's role loses its rights, you hear of it at the next check, because that fails. If somebody gets into the role that signs, you don't.

And it only tells you. It doesn't stop or undo anything, and it doesn't report what AWS refused, except on the alarm itself.

## Tests

```bash
npm test                                # the rules, a few seconds
pip install -r test/requirements.txt
npm run attacks                         # the attacks, two minutes, with Docker and Terraform
```

The attacks need no AWS account. [moto](https://github.com/getmoto/moto) plays the services, AWS's own Lambda image runs the alarm, and [`simulated_aws.py`](test/simulated_aws.py) adds what moto doesn't have: CloudTrail records, and policies with conditions. At the end the test compares every call that the alarm and the signer made with what their roles allow. Both have what they need and nothing more.

What a simulation can't show is whether AWS behaves the way its documentation says. I built it from that documentation and from real CloudTrail records that others have published, and it hasn't run in a real account yet. One thing I couldn't find in there: whether CloudTrail records it when somebody mutes a CloudWatch alarm with a mute rule.
