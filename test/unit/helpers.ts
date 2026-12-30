import { generateKeyPairSync, sign } from "node:crypto";
import type { LiveVersion } from "../../src/compare.ts";
import { hashEnvironment, textToSign, type Build, type Release } from "../../src/release.ts";
import { releaseKey, type Store, type StoredFile } from "../../src/store.ts";

export const minutes = (count: number): Date => new Date(Date.UTC(2026, 0, 1, 12, count));

export interface Key {
  publicKey: string;
  sign(text: string): string;
}

export function newKey(): Key {
  const { publicKey, privateKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  return {
    publicKey: publicKey.export({ type: "spki", format: "pem" }).toString(),
    sign: (text) => sign("sha256", Buffer.from(text), privateKey).toString("base64"),
  };
}

export const VARIABLES = { API: "https://api.example.com", TOKEN: "not-a-real-token" };

export const aBuild = (changes: Partial<Build> = {}): Build => ({
  release: 1,
  code: "code-1",
  handler: "index.handler",
  runtime: "nodejs24.x",
  role: "arn:aws:iam::123456789012:role/shop",
  layers: ["arn:aws:lambda:us-east-1:123456789012:layer:a:1", "arn:aws:lambda:us-east-1:123456789012:layer:b:1"],
  environment: hashEnvironment(VARIABLES),
  ...changes,
});

/** The build as AWS would show it. Give the variables if they aren't the usual ones. */
export const running = (build: Build, changes: Partial<LiveVersion> = {}): LiveVersion => ({
  version: "$LATEST",
  code: build.code,
  handler: build.handler,
  runtime: build.runtime,
  role: build.role,
  layers: build.layers,
  environment: { variables: VARIABLES },
  ...changes,
});

export const aRelease = (number: number, functions: Release["functions"] = { shop: [aBuild()] }): Release => ({
  number,
  signedAt: minutes(0).toISOString(),
  settlesAt: minutes(60).toISOString(),
  functions,
});

export function releaseFile(release: Release, key: Key): string {
  const body = JSON.stringify(release);
  return JSON.stringify({ body, signature: key.sign(textToSign(body)) });
}

/** A bucket with versioning on, the way S3 behaves. */
export class Bucket implements Store {
  readonly #versions: (StoredFile & { content: string })[] = [];

  put(number: number, content: string, key = releaseKey(number)): void {
    this.#add(key, content, false);
  }

  /** What an ordinary delete does: S3 hides the file behind a marker. */
  delete(number: number): void {
    this.#add(releaseKey(number), "", true);
  }

  /** What only somebody can do who gets past the object lock. */
  erase(number: number): void {
    const isGone = (file: StoredFile) => file.key === releaseKey(number) && !file.deleteMarker;
    for (let index = this.#versions.findIndex(isGone); index >= 0; index = this.#versions.findIndex(isGone)) {
      this.#versions.splice(index, 1);
    }
  }

  /** S3 sorts by key, newest version first, and lists the delete markers separately. */
  async list(): Promise<StoredFile[]> {
    const newestFirst = [...this.#versions].reverse().sort((a, b) => (a.key < b.key ? -1 : a.key > b.key ? 1 : 0));
    return [...newestFirst.filter((file) => !file.deleteMarker), ...newestFirst.filter((file) => file.deleteMarker)];
  }

  async read(key: string, versionId: string): Promise<string> {
    const file = this.#versions.find((version) => version.key === key && version.versionId === versionId);
    if (!file) throw new Error("NoSuchVersion");
    return file.content;
  }

  #add(key: string, content: string, deleteMarker: boolean): void {
    const count = this.#versions.length;
    this.#versions.push({ key, content, deleteMarker, versionId: `v${count}`, writtenAt: minutes(count).toISOString() });
  }
}
