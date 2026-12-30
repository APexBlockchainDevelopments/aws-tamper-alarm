import assert from "node:assert/strict";
import { test } from "node:test";
import { changedNothing, changeIn, describe, functionName, versionIn, type Change } from "../../src/cloudtrail.ts";

const swap: Change = {
  eventSource: "lambda.amazonaws.com",
  eventName: "UpdateFunctionCode20150331v2",
  eventTime: "2026-01-01T12:00:00Z",
  sourceIPAddress: "198.51.100.7",
  userIdentity: { type: "IAMUser", arn: "arn:aws:iam::123456789012:user/mallory" },
  requestParameters: { functionName: "shop", dryRun: false },
  responseElements: {
    functionArn: "arn:aws:lambda:us-east-1:123456789012:function:shop",
    version: "$LATEST",
    codeSha256: "evil",
    handler: "index.handler",
    runtime: "nodejs24.x",
    role: "arn:aws:iam::123456789012:role/shop",
    layers: [{ arn: "arn:aws:lambda:us-east-1:123456789012:layer:a:1" }],
  },
};

test("finds the function however the caller wrote its name", () => {
  const written: [string, string | undefined][] = [
    ["shop", "shop"],
    ["shop:live", "shop"],
    ["123456789012:function:shop", "shop"],
    ["123456789012:function:shop:7", "shop"],
    ["arn:aws:lambda:us-east-1:123456789012:function:shop", "shop"],
    ["arn:aws:lambda:us-east-1:123456789012:function:shop:$LATEST", "shop"],
    ["arn:aws-us-gov:lambda:us-gov-west-1:123456789012:function:shop", "shop"],
    ["function", "function"],
    ["function:live", "function"],
    ["arn:aws:lambda:us-east-1:123456789012:function:function:live", "function"],
    ["", undefined],
    ["shop/../other", undefined],
  ];
  for (const [name, expected] of written) {
    const change = { ...swap, requestParameters: { functionName: name }, responseElements: null };
    assert.equal(functionName(change), expected, name);
  }
  assert.equal(functionName({ ...swap, requestParameters: null, responseElements: null }), undefined);
});

test("the answer from AWS counts more than what the caller wrote", () => {
  assert.equal(functionName({ ...swap, requestParameters: { functionName: "decoy" } }), "shop");
});

test("reads what the call left behind", () => {
  assert.deepEqual(versionIn(swap), {
    version: "$LATEST",
    code: "evil",
    handler: "index.handler",
    runtime: "nodejs24.x",
    role: "arn:aws:iam::123456789012:role/shop",
    layers: ["arn:aws:lambda:us-east-1:123456789012:layer:a:1"],
    environment: { notRecorded: true },
  });
  assert.equal(versionIn({ ...swap, responseElements: null }), undefined);
  assert.equal(versionIn({ ...swap, eventName: "UpdateAlias20150331", responseElements: { version: "1" } }), undefined);
});

test("a refused call and a rehearsal change nothing", () => {
  assert.equal(changedNothing(swap), false);
  assert.equal(changedNothing({ ...swap, errorCode: "AccessDenied" }), true);
  assert.equal(changedNothing({ ...swap, requestParameters: { functionName: "shop", dryRun: true } }), true);
});

test("tells a change from the regular check", () => {
  assert.equal(changeIn({ "detail-type": "AWS API Call via CloudTrail", detail: swap }), swap);
  assert.equal(changeIn({ "detail-type": "Scheduled Event", detail: {} }), undefined);
  assert.equal(changeIn({}), undefined);
  assert.equal(changeIn(null), undefined);
});

test("says who, from where and when", () => {
  assert.equal(
    describe(swap),
    "UpdateFunctionCode20150331v2 by arn:aws:iam::123456789012:user/mallory from 198.51.100.7 at 2026-01-01T12:00:00Z",
  );
  assert.match(describe({ eventSource: "x", eventName: "Y" }), /^Y by somebody unknown from an unknown address/);
});
