import assert from "node:assert/strict";
import { test } from "node:test";
import { readTerraform } from "../../src/terraform.ts";

const covers = { region: "us-east-1", prefix: "shop-" };

const checkout = {
  function_name: "shop-checkout",
  region: "us-east-1",
  package_type: "Zip",
  filename: "build/checkout.zip",
  handler: "index.handler",
  runtime: "nodejs24.x",
  role: "arn:aws:iam::123456789012:role/shop",
  layers: null,
  environment: [{ variables: { TABLE: "orders" } }],
};

const resource = (values: object, type = "aws_lambda_function") => ({
  address: `${type}.${(values as { function_name?: string }).function_name}`,
  mode: "managed",
  type,
  values,
});

const change = (values: object | null, before: object | null, actions: string[], after_unknown = {}) => ({
  ...resource(values ?? before ?? {}),
  change: { actions, before, after: values, after_unknown },
});

const read = (plan: object) => readTerraform(JSON.stringify(plan), covers);
const planned = (...resources: object[]) => ({ planned_values: { root_module: { resources } } });

test("reads a function from a plan, from the state and from nested modules", () => {
  const expected = {
    name: "shop-checkout",
    zip: "build/checkout.zip",
    handler: "index.handler",
    runtime: "nodejs24.x",
    role: "arn:aws:iam::123456789012:role/shop",
    layers: [],
    environment: { TABLE: "orders" },
  };
  const resources = [resource(checkout), resource({ name: "x" }, "aws_iam_role"), { ...resource(checkout), mode: "data" }];
  const nested = { child_modules: [{ child_modules: [{ resources }] }] };

  assert.deepEqual(read(planned(...resources)).functions, [expected]);
  assert.deepEqual(read({ values: { root_module: { resources } } }).functions, [expected]);
  assert.deepEqual(read({ planned_values: { root_module: nested } }).functions, [expected]);
});

test("a function without variables or layers", () => {
  const [found] = read(planned(resource({ ...checkout, environment: [], layers: [] }))).functions;
  assert.deepEqual([found?.environment, found?.layers], [{}, []]);
});

test("says which functions the alarm doesn't cover", () => {
  const plan = read(planned(resource({ ...checkout, region: "eu-west-1" }), resource({ ...checkout, function_name: "blog" })));
  assert.deepEqual(plan.functions, []);
  assert.deepEqual(plan.notCovered, [
    "shop-checkout is in eu-west-1, this alarm watches us-east-1",
    "blog doesn't start with shop-",
  ]);
});

test("refuses what it can't sign", () => {
  const refused: [string, object, RegExp][] = [
    ["an image", planned(resource({ ...checkout, package_type: "Image" })), /container image/],
    ["code from S3", planned(resource({ ...checkout, filename: null, s3_key: "x" })), /isn't deployed from a zip file/],
    ["some other JSON", { functions: [] }, /isn't the output of terraform show/],
    [
      "a role that doesn't exist yet",
      { ...planned(resource(checkout)), resource_changes: [change(checkout, null, ["create"], { role: true })] },
      /won't know its role before the apply/,
    ],
    [
      "a name that isn't known yet",
      {
        ...planned({ ...resource({ ...checkout, function_name: undefined }), address: "aws_lambda_function.new" }),
        resource_changes: [
          { ...change(checkout, null, ["create"], { function_name: true }), address: "aws_lambda_function.new" },
        ],
      },
      /aws_lambda_function\.new: Terraform won't know its function_name/,
    ],
    [
      "a variable that isn't known yet",
      {
        ...planned(resource(checkout)),
        resource_changes: [change(checkout, null, ["create"], { environment: [{ variables: { TABLE: true } }] })],
      },
      /won't know its environment/,
    ],
  ];
  for (const [what, plan, reason] of refused) assert.throws(() => read(plan), { message: reason }, what);
});

test("finds the functions that a plan deletes, but not the ones it replaces", () => {
  const refunds = { ...checkout, function_name: "shop-refunds" };
  const renamed = { ...checkout, function_name: "shop-new" };
  const { deleted } = read({
    ...planned(),
    resource_changes: [
      change(null, checkout, ["delete"]),
      change(refunds, refunds, ["delete", "create"]),
      change(renamed, { ...checkout, function_name: "shop-old" }, ["create", "delete"]),
    ],
  });
  assert.deepEqual(deleted, ["shop-checkout", "shop-old"]);
});

test("warns about changes that didn't come from Terraform", () => {
  const drift = (after: object | null, before = checkout) => change(after, before, ["update"]);
  const { warnings } = read({
    ...planned(),
    resource_drift: [
      drift({ ...checkout, code_sha256: "evil", handler: "debug.handler" }),
      drift({ ...checkout, last_modified: "later", layers: [] }),
      drift(null),
      drift({ ...checkout, function_name: "blog", code_sha256: "evil" }, { ...checkout, function_name: "blog" }),
    ],
  });
  assert.deepEqual(warnings, [
    "shop-checkout was changed outside Terraform: code_sha256, handler.",
    "shop-checkout was deleted outside Terraform.",
  ]);
});
