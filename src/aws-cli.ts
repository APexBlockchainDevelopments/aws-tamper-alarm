import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { textToSign } from "./release.ts";
import { PREFIX, type Store } from "./store.ts";

/** What `terraform output -json signer` prints. None of it is secret. */
export interface SignerConfig {
  bucket: string;
  keyId: string;
  publicKey: string;
  region: string;
  prefix: string;
}

/**
 * The signer uses the AWS command line tool, which build machines have anyway. That way no code
 * from npm runs next to the credentials that may sign.
 */
export class Aws implements Store {
  readonly #config: SignerConfig;

  constructor(config: SignerConfig) {
    this.#config = config;
  }

  async list() {
    interface Listed {
      Key: string;
      VersionId: string;
      LastModified: string;
    }
    const output = this.#run("s3api", "list-object-versions", "--bucket", this.#config.bucket, "--prefix", PREFIX);
    const page = JSON.parse(output || "{}") as { Versions?: Listed[]; DeleteMarkers?: Listed[] };
    const files = (listed: Listed[] | undefined, deleteMarker: boolean) =>
      (listed ?? []).map((file) => ({
        key: file.Key,
        versionId: file.VersionId,
        writtenAt: file.LastModified,
        deleteMarker,
      }));
    return [...files(page.Versions, false), ...files(page.DeleteMarkers, true)];
  }

  async read(key: string, versionId: string) {
    return withFile("", (path) => {
      this.#run("s3api", "get-object", "--bucket", this.#config.bucket, "--key", key, "--version-id", versionId, path);
      return readFileSync(path, "utf8");
    });
  }

  /** Never overwrites: S3 refuses if the file exists, for example because another build was faster. */
  async create(key: string, content: string) {
    withFile(content, (path) =>
      this.#run("s3api", "put-object", "--bucket", this.#config.bucket, "--key", key, "--body", path,
        "--content-type", "application/json", "--checksum-algorithm", "SHA256", "--if-none-match", "*"),
    );
  }

  async sign(body: string): Promise<string> {
    const message = Buffer.from(textToSign(body)).toString("base64");
    const output = this.#run("kms", "sign", "--key-id", this.#config.keyId, "--message", message,
      "--message-type", "RAW", "--signing-algorithm", "ECDSA_SHA_256", "--cli-binary-format", "base64");
    return (JSON.parse(output) as { Signature: string }).Signature;
  }

  #run(...args: string[]): string {
    try {
      return execFileSync("aws", [...args, "--region", this.#config.region, "--output", "json", "--no-cli-pager"], {
        encoding: "utf8",
        stdio: ["ignore", "pipe", "pipe"],
        maxBuffer: 256 * 1024 * 1024,
      });
    } catch (error) {
      const { stderr, message } = error as { stderr?: string; message: string };
      throw new Error(`aws ${args[0]} ${args[1]} failed: ${stderr?.trim() || message}`);
    }
  }
}

function withFile<Result>(content: string, use: (path: string) => Result): Result {
  const directory = mkdtempSync(join(tmpdir(), "tamper-alarm-"));
  try {
    const path = join(directory, "release.json");
    writeFileSync(path, content);
    return use(path);
  } finally {
    rmSync(directory, { recursive: true });
  }
}
