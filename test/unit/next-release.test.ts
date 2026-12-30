import assert from "node:assert/strict";
import { test } from "node:test";
import { nextRelease, type ShippedFunction } from "../../src/next-release.ts";
import type { Release } from "../../src/release.ts";
import { minutes, VARIABLES } from "./helpers.ts";

const shop = (changes: Partial<ShippedFunction> = {}): ShippedFunction => ({
  name: "shop",
  code: "code-1",
  handler: "index.handler",
  runtime: "nodejs24.x",
  role: "role/shop",
  layers: [],
  environment: VARIABLES,
  ...changes,
});

const first = nextRelease(undefined, 1, [shop()], [], minutes(0), 60).release;

/** Code and retirement of every build, in order. */
const history = (release: Release, name = "shop") =>
  release.functions[name]?.map(({ code, retiresAt }) => [code, retiresAt]);

test("signs a function for the first time", () => {
  const { release, changes } = nextRelease(undefined, 1, [shop()], [], minutes(0), 60);
  assert.deepEqual(changes, ["shop: signed for the first time"]);
  assert.equal(release.settlesAt, minutes(60).toISOString());
  assert.deepEqual(history(release), [["code-1", undefined]]);
  assert.doesNotMatch(JSON.stringify(release), /not-a-real-token|api\.example\.com/);
});

test("has nothing to say if nothing changed", () => {
  assert.deepEqual(nextRelease(first, 2, [shop()], [], minutes(5), 60).changes, []);
});

test("a function may have the name of something that every object has", () => {
  const { release, changes } = nextRelease(first, 2, [shop({ name: "constructor" })], [], minutes(5), 60);
  assert.deepEqual(changes, ["constructor: signed for the first time"]);
  assert.deepEqual(history(release, "constructor"), [["code-1", undefined]]);
});

test("keeps what this plan doesn't mention", () => {
  const { release } = nextRelease(first, 2, [shop({ name: "other" })], [], minutes(5), 60);
  assert.deepEqual(Object.keys(release.functions), ["shop", "other"]);
});

test("new code retires the old build after the grace period, and only once", () => {
  const second = nextRelease(first, 2, [shop({ code: "code-2" })], [], minutes(100), 60);
  assert.deepEqual(second.changes, ["shop: new code"]);
  assert.deepEqual(history(second.release), [["code-1", minutes(160).toISOString()], ["code-2", undefined]]);

  const third = nextRelease(second.release, 3, [shop({ code: "code-3" })], [], minutes(500), 60);
  assert.deepEqual(history(third.release), [
    ["code-1", minutes(160).toISOString()],
    ["code-2", minutes(560).toISOString()],
    ["code-3", undefined],
  ]);
});

test("new settings are a new build too", () => {
  const { release, changes } = nextRelease(first, 2, [shop({ environment: {}, role: "role/b" })], [], minutes(9), 60);
  assert.deepEqual(changes, ["shop: new role, environment"]);
  assert.equal(release.functions.shop?.length, 2);
});

test("going back on purpose makes the old build current again", () => {
  const second = nextRelease(first, 2, [shop({ code: "code-2" })], [], minutes(100), 60).release;
  const { release, changes } = nextRelease(second, 3, [shop()], [], minutes(200), 60);
  assert.deepEqual(changes, ["shop: back to the build from release 1"]);
  assert.deepEqual(history(release), [["code-2", minutes(260).toISOString()], ["code-1", undefined]]);
});

test("a deleted function stays on the list, and can be deployed again on purpose", () => {
  const second = nextRelease(first, 2, [], ["shop", "unknown"], minutes(100), 60);
  assert.deepEqual(second.changes, ["shop: deleted by this plan"]);
  assert.deepEqual(history(second.release), [["code-1", minutes(160).toISOString()]]);

  assert.deepEqual(nextRelease(second.release, 3, [], ["shop"], minutes(300), 60).changes, []);

  const back = nextRelease(second.release, 3, [shop()], [], minutes(300), 60);
  assert.deepEqual(back.changes, ["shop: back to the build from release 1"]);
  assert.deepEqual(history(back.release), [["code-1", undefined]]);
});
