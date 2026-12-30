import { isBuild, isSame, PARTS, type LiveVersion } from "./compare.ts";
import { buildsOf, hashEnvironment, type Build, type Release } from "./release.ts";
import type { PlannedFunction } from "./terraform.ts";

export type ShippedFunction = Omit<PlannedFunction, "zip"> & { code: string };

/**
 * Works out the next release: everything the last one knew, plus the builds that are new now.
 *
 * A replaced build stays on the list for good, because its published versions can still be called.
 * It only gets a date from which on nothing should serve it by default. The same goes for the
 * builds of a function that you delete, so the alarm rings if somebody brings it back.
 */
export function nextRelease(
  previous: Release | undefined,
  number: number,
  shipped: ShippedFunction[],
  deleted: string[],
  now: Date,
  graceMinutes: number,
): { release: Release; changes: string[] } {
  const settlesAt = new Date(now.getTime() + graceMinutes * 60_000).toISOString();
  const retire = (builds: Build[]) => builds.map((build) => ({ retiresAt: settlesAt, ...build }));
  const functions = new Map(Object.entries(previous?.functions ?? {}));
  const changes: string[] = [];

  for (const wanted of shipped) {
    const builds = (previous && buildsOf(previous, wanted.name)) ?? [];
    const current = builds.at(-1);
    const target = asLive(wanted);
    if (current && !current.retiresAt && isBuild(target, current)) continue;

    const earlier = builds.find((build) => isBuild(target, build));
    const others = builds.filter((build) => build !== earlier);
    functions.set(wanted.name, [...retire(others), earlier ? unretire(earlier) : newBuild(wanted, number)]);

    if (earlier) changes.push(`${wanted.name}: back to the build from release ${earlier.release}`);
    else if (!current) changes.push(`${wanted.name}: signed for the first time`);
    else changes.push(`${wanted.name}: new ${PARTS.filter((part) => !isSame(part, target, current)).join(", ")}`);
  }

  for (const name of deleted) {
    const builds = functions.get(name) ?? [];
    if (builds.every((build) => build.retiresAt)) continue;
    functions.set(name, retire(builds));
    changes.push(`${name}: deleted by this plan`);
  }
  return {
    release: { number, signedAt: now.toISOString(), settlesAt, functions: Object.fromEntries(functions) },
    changes,
  };
}

const asLive = ({ environment, ...rest }: ShippedFunction): LiveVersion => ({
  ...rest,
  version: "",
  environment: { variables: environment },
});

const newBuild = ({ code, handler, runtime, role, layers, environment }: ShippedFunction, release: number): Build => ({
  release,
  code,
  handler,
  runtime,
  role,
  layers,
  environment: hashEnvironment(environment),
});

function unretire({ retiresAt: _, ...build }: Build): Build {
  return build;
}
