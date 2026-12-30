/** A function the way Terraform is about to deploy it. */
export interface PlannedFunction {
  name: string;
  zip: string;
  handler: string;
  runtime: string;
  role: string;
  layers: string[];
  environment: Record<string, string>;
}

export interface Plan {
  functions: PlannedFunction[];
  /** The functions this plan deletes. */
  deleted: string[];
  /** Functions this alarm doesn't cover, and why. */
  notCovered: string[];
  /** What a person should look at before signing. */
  warnings: string[];
}

type Values = Record<string, unknown>;

interface Module {
  resources?: { address: string; mode: string; type: string; values: Values }[];
  child_modules?: Module[];
}

interface ResourceChange {
  address: string;
  mode: string;
  type: string;
  change: { actions: string[]; before: Values | null; after: Values | null; after_unknown?: Values };
}

interface TerraformJson {
  planned_values?: { root_module: Module };
  values?: { root_module: Module };
  resource_changes?: ResourceChange[];
  resource_drift?: ResourceChange[];
}

/** The settings that get signed, by the name Terraform has for them. */
const SIGNED = ["filename", "handler", "runtime", "role", "layers", "environment"];

/**
 * Reads the output of `terraform show -json`, for a plan or for the current state.
 *
 * What gets signed comes from here, from your code and your build. It never comes from what is
 * running in AWS, because that may already have been changed.
 */
export function readTerraform(text: string, covers: { region: string; prefix: string }): Plan {
  const json = JSON.parse(text) as TerraformJson;
  const root = json.planned_values?.root_module ?? json.values?.root_module;
  if (!root) throw new Error("This isn't the output of terraform show -json.");

  const changes = (json.resource_changes ?? []).filter(isFunction);
  const plan: Plan = { functions: [], deleted: [], notCovered: [], warnings: [] };
  const errors: string[] = [];

  for (const { address, values } of resourcesIn(root).filter(isFunction)) {
    const name = String(values.function_name ?? address);
    const unknown = changes.find((change) => change.address === address)?.change.after_unknown ?? {};
    const missing = ["function_name", ...SIGNED].filter((key) => isUnknown(unknown[key]));
    const isNamed = !missing.includes("function_name");

    if (values.region !== undefined && values.region !== covers.region) {
      plan.notCovered.push(`${name} is in ${values.region}, this alarm watches ${covers.region}`);
      continue;
    }
    if (isNamed && !name.startsWith(covers.prefix)) {
      plan.notCovered.push(`${name} doesn't start with ${covers.prefix}`);
      continue;
    }
    if (values.package_type === "Image") {
      errors.push(`${name} is a container image. Only functions deployed from a zip file can be signed.`);
      continue;
    }
    if (missing.length > 0) {
      errors.push(
        `${name}: Terraform won't know its ${missing.join(" and ")} before the apply. ` +
          "Apply first, then sign what terraform show -json says without a plan.",
      );
      continue;
    }
    if (typeof values.filename !== "string") {
      errors.push(`${name} isn't deployed from a zip file on this computer, so its code can't be signed.`);
      continue;
    }
    plan.functions.push({
      name,
      zip: values.filename,
      handler: String(values.handler ?? ""),
      runtime: String(values.runtime ?? ""),
      role: String(values.role ?? ""),
      layers: (values.layers as string[] | null) ?? [],
      environment: variablesOf(values),
    });
  }

  if (errors.length > 0) throw new Error(errors.join("\n"));

  for (const { change } of changes) {
    const before = change.before?.function_name;
    if (change.actions.includes("delete") && before !== change.after?.function_name) plan.deleted.push(String(before));
  }
  for (const { address, change } of (json.resource_drift ?? []).filter(isFunction)) {
    const name = String(change.before?.function_name ?? address);
    if (!name.startsWith(covers.prefix)) continue;
    const drifted = ["code_sha256", ...SIGNED].filter((key) => !isEqual(change.before?.[key], change.after?.[key]));
    if (change.after === null) plan.warnings.push(`${name} was deleted outside Terraform.`);
    else if (drifted.length > 0) plan.warnings.push(`${name} was changed outside Terraform: ${drifted.join(", ")}.`);
  }
  return plan;
}

const isFunction = (resource: { mode: string; type: string }): boolean =>
  resource.mode === "managed" && resource.type === "aws_lambda_function";

const resourcesIn = (module: Module): NonNullable<Module["resources"]> => [
  ...(module.resources ?? []),
  ...(module.child_modules ?? []).flatMap(resourcesIn),
];

const variablesOf = (values: Values): Record<string, string> =>
  (values.environment as { variables: Record<string, string> | null }[] | null)?.[0]?.variables ?? {};

/** Terraform marks what it will only know after the apply with true, at any depth. */
const isUnknown = (value: unknown): boolean =>
  value === true || (typeof value === "object" && value !== null && Object.values(value).some(isUnknown));

/** Terraform uses null and an empty list for the same thing. */
const isEqual = (a: unknown, b: unknown): boolean => {
  const normal = (value: unknown) => JSON.stringify(Array.isArray(value) && value.length === 0 ? null : (value ?? null));
  return normal(a) === normal(b);
};
