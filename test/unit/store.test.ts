import assert from "node:assert/strict";
import { beforeEach, test } from "node:test";
import { newestRelease } from "../../src/store.ts";
import { aRelease, Bucket, newKey, releaseFile } from "./helpers.ts";

const key = newKey();
let bucket: Bucket;

beforeEach(() => {
  bucket = new Bucket();
  for (const number of [1, 2, 3]) bucket.put(number, releaseFile(aRelease(number), key));
});

async function expect(number: number | undefined, tampering: RegExp[], next: number) {
  const found = await newestRelease(bucket, key.publicKey);
  assert.equal(found.release?.number, number);
  assert.equal(found.tampering.length, tampering.length, found.tampering.join("\n"));
  tampering.forEach((text, index) => assert.match(found.tampering[index] ?? "", text));
  assert.equal(found.next, next);
}

test("finds the newest release", () => expect(3, [], 4));

test("still finds it after somebody deleted it", async () => {
  bucket.delete(3);
  await expect(3, [/Release 3 was deleted/], 4);
});

test("still finds it after somebody overwrote it, twice, and deleted it", async () => {
  bucket.put(3, releaseFile(aRelease(3), newKey()));
  bucket.put(3, "garbage");
  bucket.delete(3);
  await expect(3, [/overwritten/, /overwritten/, /deleted/], 4);
});

test("a forged release doesn't count, and doesn't hide the real one", async () => {
  bucket.put(4, releaseFile(aRelease(4), newKey()));
  await expect(3, [/00000004.json.*your key didn't sign it/], 5);
});

test("an old release under a new number doesn't count", async () => {
  bucket.put(4, releaseFile(aRelease(1), key));
  await expect(3, [/copy of release 1/], 5);
});

test("a file with a huge number can't use up the numbers", async () => {
  bucket.put(Number.MAX_SAFE_INTEGER, "garbage");
  await expect(3, [/isn't a release file/], 4);
});

test("only exact file names count", async () => {
  for (const name of ["releases/4.json", "releases/000000004.json", "releases/00000004.json.bak", "releases/x.json"]) {
    bucket.put(0, releaseFile(aRelease(4), key), name);
  }
  await expect(3, [], 4);
});

test("says so if a release was erased for good and only the marker is left", async () => {
  bucket.delete(3);
  bucket.erase(3);
  await expect(2, [/Release 3 was deleted, and nothing is left/], 4);
});

test("says so if there is nothing at all", async () => {
  bucket = new Bucket();
  await expect(undefined, [/no signed release/], 1);
});

test("an error while reading is an error, not a forged release", async () => {
  bucket.read = () => Promise.reject(new Error("AccessDenied"));
  await assert.rejects(newestRelease(bucket, key.publicKey), /AccessDenied/);
});
