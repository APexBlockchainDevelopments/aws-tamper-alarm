import { createHash, createHmac, randomBytes, verify } from "node:crypto";

/** One build of a function: its code and the settings it was shipped with. */
export interface Build {
  /** The release that signed this build first. */
  release: number;
  /** Base64 SHA-256 of the zip. AWS calls this CodeSha256. */
  code: string;
  handler: string;
  runtime: string;
  role: string;
  /** In order: a later layer can overwrite files of an earlier one. */
  layers: string[];
  environment: HashedEnvironment;
  /** Set once a newer build has replaced this one, or the function was deleted on purpose. */
  retiresAt?: string;
}

/** The names in the clear, the values only as keyed hashes. A release never holds a secret. */
export interface HashedEnvironment {
  salt: string;
  values: Record<string, string>;
}

export interface Release {
  number: number;
  signedAt: string;
  /** Until then the deploy may still be under way: a new function may not exist yet. */
  settlesAt: string;
  /** Every build ever signed, by function, the current one last. */
  functions: Record<string, Build[]>;
}

export const sha256 = (data: string | Uint8Array, encoding: "hex" | "base64"): string =>
  createHash("sha256").update(data).digest(encoding);

export function hashEnvironment(
  variables: Record<string, string>,
  salt: string = randomBytes(16).toString("base64"),
): HashedEnvironment {
  const hash = (name: string, value: string) =>
    createHmac("sha256", salt).update(`${name}=${value}`).digest("base64");
  return {
    salt,
    values: Object.fromEntries(Object.entries(variables).map(([name, value]) => [name, hash(name, value)])),
  };
}

/** The builds of one function. A function may be called "constructor", so ask for own keys only. */
export const buildsOf = (release: Release, name: string): Build[] | undefined =>
  Object.hasOwn(release.functions, name) ? release.functions[name] : undefined;

/**
 * What the key signs: one line that says what this is for, and the hash of the release.
 * A signature that the same key made for something else can't be passed off as a release.
 */
export const textToSign = (body: string): string =>
  `aws-tamper-alarm release v1\nsha256:${sha256(body, "hex")}\n`;

export const isSigned = (body: string, signature: string, publicKey: string): boolean =>
  verify("sha256", Buffer.from(textToSign(body)), publicKey, Buffer.from(signature, "base64"));

/** Opens a release file, or says why it can't be trusted. */
export function openRelease(file: string, number: number, publicKey: string): Release {
  let body: unknown;
  let signature: unknown;
  try {
    ({ body, signature } = JSON.parse(file));
  } catch {
    throw new Error("it isn't a release file");
  }
  if (typeof body !== "string" || typeof signature !== "string") throw new Error("it isn't a release file");
  if (!isSigned(body, signature, publicKey)) throw new Error("your key didn't sign it");

  const release = JSON.parse(body) as Release;
  if (release.number !== number) throw new Error(`it is a copy of release ${release.number}`);
  return release;
}
