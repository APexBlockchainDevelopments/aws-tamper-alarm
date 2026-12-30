import assert from "node:assert/strict";
import { test } from "node:test";
import { buildsOf, hashEnvironment, openRelease, sha256, textToSign, type Release } from "../../src/release.ts";
import { aBuild, aRelease, newKey, releaseFile } from "./helpers.ts";

const key = newKey();

test("a signed release opens", () => {
  const release = aRelease(7);
  assert.deepEqual(openRelease(releaseFile(release, key), 7, key.publicKey), release);
});

test("nothing else opens", () => {
  const body = JSON.stringify(aRelease(7));
  const signature = key.sign(textToSign(body));
  const evil = JSON.stringify(aRelease(7, { shop: [aBuild({ code: "evil" })] }));

  const refused: [string, string, RegExp][] = [
    ["not JSON", "<html>", /isn't a release file/],
    ["JSON without a signature", JSON.stringify({ body }), /isn't a release file/],
    ["null", "null", /isn't a release file/],
    ["another body under a real signature", JSON.stringify({ body: evil, signature }), /didn't sign it/],
    ["somebody else's key", releaseFile(aRelease(7), newKey()), /didn't sign it/],
    ["an empty signature", JSON.stringify({ body, signature: "" }), /didn't sign it/],
    ["a signature for something else", JSON.stringify({ body, signature: key.sign(body) }), /didn't sign it/],
    ["a signature for the bare hash", JSON.stringify({ body, signature: key.sign(sha256(body, "hex")) }), /didn't sign it/],
    ["an old release under a new number", releaseFile(aRelease(6), key), /copy of release 6/],
  ];
  for (const [what, file, reason] of refused) {
    assert.throws(() => openRelease(file, 7, key.publicKey), { message: reason }, what);
  }
});

test("a release holds the names of the variables, and no value", () => {
  const { salt, values } = hashEnvironment({ PASSWORD: "not-a-real-password", COPY: "not-a-real-password" });
  assert.deepEqual(Object.keys(values), ["PASSWORD", "COPY"]);
  assert.doesNotMatch(JSON.stringify({ salt, values }), /not-a-real-password/);

  // Nothing shows that two variables, or two builds, share a value.
  assert.notEqual(values.PASSWORD, values.COPY);
  assert.notEqual(values.PASSWORD, hashEnvironment({ PASSWORD: "not-a-real-password" }).values.PASSWORD);
});

test("a function may have the name of something that every object has", () => {
  const release = JSON.parse('{"functions":{"__proto__":[{"code":"a"}]}}') as Release;
  assert.equal(buildsOf(release, "constructor"), undefined);
  assert.equal(buildsOf(release, "__proto__")?.[0]?.code, "a");
});
