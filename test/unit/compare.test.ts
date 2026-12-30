import assert from "node:assert/strict";
import { test } from "node:test";
import { compare, whatIsWrong, type Alias, type LiveVersion } from "../../src/compare.ts";
import { hashEnvironment, type Build } from "../../src/release.ts";
import { aBuild, minutes, running, VARIABLES } from "./helpers.ts";

const now = minutes(100);
const retired = { retiresAt: minutes(60).toISOString() };
const live = (...versions: string[]): Alias => ({ name: "live", versions });

/** Expects one problem for each text, in this order. */
function expect(builds: Build[], versions: LiveVersion[], aliases: Alias[], problems: RegExp[], at = now) {
  const found = compare("shop", versions, aliases, builds, at);
  assert.equal(found.length, problems.length, found.join("\n") || "nothing was reported");
  problems.forEach((text, index) => assert.match(found[index] ?? "", text));
}

test("silent if everything is what was signed", () => {
  const build = aBuild();
  expect([build], [running(build), running(build, { version: "1" })], [live("1")], []);
});

test("every kind of change is reported, and says what it is", () => {
  const build = aBuild();
  const [a = "", b = ""] = build.layers;
  const changes: [Partial<LiveVersion>, RegExp][] = [
    [{ code: "evil" }, /runs code that was never signed \(CodeSha256 evil\)/],
    [{ handler: "debug.handler" }, /The handler is debug\.handler, you signed index\.handler/],
    [{ runtime: "nodejs18.x" }, /The runtime is nodejs18\.x, you signed nodejs24\.x/],
    [{ role: "arn:aws:iam::123456789012:role/admin" }, /The role is .*admin, you signed .*shop/],
    [{ layers: [a, b, "evil"] }, /The layers are .*evil/],
    [{ layers: [b, a] }, /The layers are .*b:1, then .*a:1, you signed .*a:1, then .*b:1/],
    [{ layers: [] }, /The layers are none/],
    [{ environment: { variables: { ...VARIABLES, NODE_OPTIONS: "--import x" } } }, /NODE_OPTIONS was added/],
    [{ environment: { variables: { ...VARIABLES, API: "https://evil.example.com" } } }, /API has another value/],
    [{ environment: { variables: { API: VARIABLES.API } } }, /TOKEN is gone/],
    [{ environment: { unreadable: "AccessDeniedException" } }, /can't show the variables: AccessDeniedException/],
  ];
  for (const [change, text] of changes) {
    expect([build], [running(build, change)], [], [text]);
    expect([build], [running(build), running(build, { version: "7", ...change })], [], [/version 7,/]);
  }
});

test("no message holds the value of a variable", () => {
  const build = aBuild();
  const swapped = { API: VARIABLES.TOKEN, TOKEN: VARIABLES.API, NEW: "another-secret" };
  const [problem = ""] = compare("shop", [running(build, { environment: { variables: swapped } })], [], [build], now);
  assert.match(problem, /API has another value.*NEW was added.*TOKEN has another value/);
  for (const value of Object.values(swapped)) assert.ok(!problem.includes(value));
});

test("a hidden version is reported, although nothing leads to it", () => {
  const build = aBuild();
  expect([build], [running(build), running(build, { version: "2", code: "evil" })], [], [/version 2, runs code/]);
});

test("a small share of the traffic is enough", () => {
  const build = aBuild();
  const versions = [running(build), running(build, { version: "1" }), running(build, { version: "2", code: "evil" })];
  expect([build], versions, [live("1", "2")], [/version 2 \(alias live\), runs code that was never signed/]);
});

test("an old build may exist, but nothing may lead to it", () => {
  const old = aBuild({ release: 1, code: "old", ...retired });
  const current = aBuild({ release: 2, code: "new" });
  const versions = [running(current), running(old, { version: "1" }), running(current, { version: "2" })];

  expect([old, current], versions, [live("2")], []);
  expect([old, current], versions, [live("1")], [/version 1 \(alias live\), runs an old build again.*release 1.*release 2/]);
  expect([old, current], versions, [live("2", "1")], [/version 1 \(alias live\), runs an old build again/]);
  expect([old, current], [running(old)], [], [/\$LATEST, runs an old build again/]);

  // Unless the same build was signed again since.
  expect([old, aBuild({ release: 2, code: "old" })], [running(old)], [], []);
});

test("compares with the settings that were signed last", () => {
  const old = aBuild({ handler: "old.handler", ...retired });
  const current = aBuild({ release: 2, handler: "new.handler" });
  expect([old, current], [running(current, { handler: "evil.handler" })], [], [/evil\.handler, you signed new\.handler/]);
});

test("a CloudTrail record doesn't show the variables, and that isn't a problem", () => {
  const build = aBuild();
  const recorded = { environment: { notRecorded: true } } as const;
  assert.equal(whatIsWrong(running(build, recorded), [build], now), undefined);
  assert.match(whatIsWrong(running(build, { ...recorded, code: "evil" }), [build], now) ?? "", /never signed/);
});

test("a deploy that is half done is fine until the old build retires", () => {
  const variables = { API: "https://new.example.com" };
  const old = aBuild({ code: "old", ...retired });
  const current = aBuild({ release: 2, code: "new", environment: hashEnvironment(variables) });
  const between = running(old, { environment: { variables } });

  expect([old, current], [between], [], [], minutes(59));
  expect([old, current], [between], [], [/\$LATEST, runs signed code, but not with the settings/], minutes(60));
  expect([old, current], [running(current), { ...between, version: "3" }], [], [/version 3,/], minutes(59));
});

test("a function that you deleted may not come back", () => {
  const build = aBuild(retired);
  expect([build], [running(build)], [], [/shop is back, although it was deleted/]);
});

test("an empty answer from AWS is a problem, not a pass", () => {
  expect([aBuild()], [], [], [/listed no versions/]);
});

// Random functions: some history, published versions, aliases. As deployed, they are silent.
// Then one thing changes, and that has to be reported.
test("random deployments are silent, and any one change to them is not", () => {
  const random = randomNumbers(2026);
  const pick = <Item>(items: Item[]): Item => items[Math.floor(random() * items.length)] as Item;
  const seen = new Map<string, number>();

  for (let round = 0; round < 3000; round++) {
    const shipped = Array.from({ length: 1 + Math.floor(random() * 4) }, (_, index) => {
      const variables = Object.fromEntries(["A", "B", "C"].filter(() => random() < 0.5).map((name) => [name, `${random()}`]));
      const build = aBuild({
        release: index + 1,
        code: `code-${index}`,
        handler: pick(["index.handler", "main.run"]),
        role: pick(["role/one", "role/two"]),
        layers: pick([[], ["a"], ["a", "b"], ["b", "a"]]),
        environment: hashEnvironment(variables),
      });
      return { build, variables };
    });
    const current = shipped.length - 1;
    const builds = shipped.map(({ build }, index) =>
      index === current ? build : { ...build, retiresAt: minutes(pick([40, 160])).toISOString() },
    );
    const copy = (index: number, version: string) =>
      running(builds[index] as Build, { version, environment: { variables: shipped[index]?.variables ?? {} } });
    const inUse = builds.flatMap((build, index) => (!build.retiresAt || new Date(build.retiresAt) > now ? [index] : []));
    const old = builds.flatMap((_, index) => (inUse.includes(index) ? [] : [index]));

    const versions = [copy(pick(inUse), "$LATEST"), ...builds.map((_, index) => copy(index, `${index + 1}`))];
    const aliases = [live(`${pick(inUse) + 1}`), { name: "canary", versions: [`${current + 1}`, `${pick(inUse) + 1}`] }];
    expect(builds, versions, aliases, []);

    const target = pick(versions);
    const change = pick(["code", "handler", "runtime", "role", "layers", "environment", "alias", "$LATEST"] as const);
    if (change === "alias" || change === "$LATEST") {
      if (old.length === 0) continue;
      if (change === "alias") pick(aliases).versions.push(`${pick(old) + 1}`);
      else versions[0] = copy(pick(old), "$LATEST");
    } else if (change === "layers") {
      target.layers = [...target.layers, "evil"];
    } else if (change === "environment") {
      target.environment = { variables: { ...("variables" in target.environment ? target.environment.variables : {}), NEW: "1" } };
    } else {
      target[change] = "evil";
    }
    const found = compare("shop", versions, aliases, builds, now);
    assert.equal(found.length, 1, `round ${round}, ${change}: ${found.join("\n")}`);
    seen.set(change, (seen.get(change) ?? 0) + 1);
  }
  assert.equal(seen.size, 8);
  for (const [change, count] of seen) assert.ok(count > 100, `${change} came up only ${count} times`);
});

/** The same numbers every time, so that a failure can be repeated. */
function randomNumbers(seed: number): () => number {
  let state = seed;
  return () => {
    state = (state * 1664525 + 1013904223) % 4294967296;
    return state / 4294967296;
  };
}
