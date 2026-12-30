import { hashEnvironment, type Build } from "./release.ts";

/** What AWS says about one version of a function. */
export interface LiveVersion {
  /** "$LATEST", or a number for a published version. */
  version: string;
  code: string;
  handler: string;
  runtime: string;
  role: string;
  layers: string[];
  environment: Environment;
}

export type Environment =
  | { variables: Record<string, string> }
  /** AWS couldn't show the variables. That is a problem of its own. */
  | { unreadable: string }
  /** CloudTrail leaves the variables out of its records. */
  | { notRecorded: true };

export interface Alias {
  name: string;
  /** Every version the alias sends traffic to. A weighted alias has two. */
  versions: string[];
}

/**
 * Compares everything a caller can reach with what was signed.
 *
 * Two rules. Every version that exists has to be a build you signed, because anyone who may call
 * the function can call any of its versions. And what callers get by default, $LATEST and whatever
 * the aliases lead to, has to be the current build, not one that was replaced long ago.
 */
export function compare(name: string, versions: LiveVersion[], aliases: Alias[], builds: Build[], now: Date): string[] {
  if (versions.length === 0) return [`${name}: AWS listed no versions, so nothing could be checked.`];
  if (builds.every((build) => isRetired(build, now))) return [`${name} is back, although it was deleted on purpose.`];
  const problems: string[] = [];

  for (const live of versions) {
    const leadHere = aliases.filter((alias) => alias.versions.includes(live.version)).map((alias) => alias.name);
    const where = labelOf(name, live.version, leadHere);

    const wrong = whatIsWrong(live, builds, now);
    if (wrong) {
      problems.push(`${where} runs ${wrong}`);
      continue;
    }
    const isServed = live.version === "$LATEST" || leadHere.length > 0;
    const signed = builds.filter((build) => isBuild(live, build));
    if (isServed && signed.length > 0 && signed.every((build) => isRetired(build, now))) {
      problems.push(
        `${where} runs an old build again, the one from release ${signed.at(-1)?.release}. ` +
          `The current one is from release ${builds.at(-1)?.release}.`,
      );
    }
  }
  return problems;
}

/** Says what a version runs that it shouldn't, or nothing if it is a build you signed. */
export function whatIsWrong(live: LiveVersion, builds: Build[], now: Date): string | undefined {
  if (builds.some((build) => isBuild(live, build))) return undefined;

  // A deploy changes the settings and the code of $LATEST in two calls. In between, one is new and
  // the other still old. That is fine while both builds are in use, and only then.
  const inUse = builds.filter((build) => !isRetired(build, now));
  const isBetween = PARTS.every((part) => inUse.some((build) => isSame(part, live, build)));
  if (live.version === "$LATEST" && isBetween) return undefined;

  const newest = builds.filter((build) => build.code === live.code).at(-1);
  if (!newest) return `code that was never signed (CodeSha256 ${live.code}).`;
  return `signed code, but not with the settings you signed. ${differences(live, newest).join(" ")}`;
}

export const PARTS = ["code", "handler", "runtime", "role", "layers", "environment"] as const;

/** True if this is exactly what was signed: the same code with the same settings. */
export const isBuild = (live: LiveVersion, build: Build): boolean => PARTS.every((part) => isSame(part, live, build));

const isRetired = (build: Build, now: Date): boolean =>
  build.retiresAt !== undefined && now >= new Date(build.retiresAt);

export function isSame(part: (typeof PARTS)[number], live: LiveVersion, build: Build): boolean {
  if (part === "layers") return live.layers.join(" ") === build.layers.join(" ");
  if (part === "environment") return environmentDifferences(live.environment, build).length === 0;
  return live[part] === build[part];
}

function differences(live: LiveVersion, build: Build): string[] {
  const found: string[] = [];
  for (const part of ["handler", "runtime", "role"] as const) {
    if (!isSame(part, live, build)) found.push(`The ${part} is ${live[part] || "empty"}, you signed ${build[part]}.`);
  }
  if (!isSame("layers", live, build)) {
    const list = (layers: string[]) => layers.join(", then ") || "none";
    found.push(`The layers are ${list(live.layers)}, you signed ${list(build.layers)}.`);
  }
  return [...found, ...environmentDifferences(live.environment, build)];
}

/** Names the variables that differ. Their values never leave this function. */
function environmentDifferences(environment: Environment, build: Build): string[] {
  if ("notRecorded" in environment) return [];
  if ("unreadable" in environment) return [`AWS can't show the variables: ${environment.unreadable}.`];

  const signed = build.environment.values;
  const running = hashEnvironment(environment.variables, build.environment.salt).values;
  const names = [...new Set([...Object.keys(signed), ...Object.keys(running)])].sort();
  return names.flatMap((name) => {
    if (!Object.hasOwn(signed, name)) return [`The variable ${name} was added.`];
    if (!Object.hasOwn(running, name)) return [`The variable ${name} is gone.`];
    return running[name] === signed[name] ? [] : [`The variable ${name} has another value.`];
  });
}

function labelOf(name: string, version: string, aliases: string[]): string {
  const where = version === "$LATEST" ? version : `version ${version}`;
  return aliases.length > 0 ? `${name}, ${where} (alias ${aliases.join(", ")}),` : `${name}, ${where},`;
}
