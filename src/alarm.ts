import { setTimeout as pause } from "node:timers/promises";
import {
  LambdaClient,
  ListAliasesCommand,
  ListVersionsByFunctionCommand,
  type AliasConfiguration,
  type FunctionConfiguration,
} from "@aws-sdk/client-lambda";
import { GetObjectCommand, ListObjectVersionsCommand, S3Client } from "@aws-sdk/client-s3";
import { PublishCommand, SNSClient } from "@aws-sdk/client-sns";
import { changedNothing, changeIn, describe, functionName, versionIn, type Change } from "./cloudtrail.ts";
import { compare, whatIsWrong, type Alias, type Environment, type LiveVersion } from "./compare.ts";
import { buildsOf, type Release } from "./release.ts";
import { newestRelease, PREFIX, type Store, type StoredFile } from "./store.ts";

const lambda = new LambdaClient();
const s3 = new S3Client();
const sns = new SNSClient();

const { RELEASES_BUCKET = "", PUBLIC_KEY = "", TOPIC_ARN = "", WATCH_PREFIX = "" } = process.env;

/**
 * Runs on a schedule and checks every signed function. Runs again whenever somebody changes a
 * function, and checks that one.
 */
export async function handler(event: unknown): Promise<void> {
  const change = changeIn(event);
  if (change && changedNothing(change)) return;

  // The guard reports changes to this alarm. This alarm reports changes to the guard, and those are
  // the only calls to other services that get here.
  if (change && change.eventSource !== "lambda.amazonaws.com") {
    await report(["Somebody changed the guard of this alarm."], change);
    return;
  }

  const changed = change && functionName(change);
  if (changed && !changed.startsWith(WATCH_PREFIX)) return;

  const { release, tampering } = await newestRelease(releases, PUBLIC_KEY);
  const problems = [...tampering];
  const failures: string[] = [];

  for (const name of changed ? [changed] : Object.keys(release?.functions ?? {})) {
    try {
      problems.push(...(await check(name, release, change)));
    } catch (error) {
      failures.push(`${name} could not be checked: ${(error as Error).message}`);
    }
    // AWS allows 15 of these calls a second for the whole account. Leave some for the deploys.
    if (!changed) await pause(200);
  }

  if (problems.length > 0) await report(problems, change);
  console.log(JSON.stringify({ release: release?.number, changed, problems: problems.length, failures }));

  // An error here rings the second alarm, the one that watches this function.
  if (failures.length > 0) throw new Error(failures.join("\n"));
}

async function check(name: string, release: Release | undefined, change: Change | undefined): Promise<string[]> {
  const builds = release && buildsOf(release, name);
  const live = await read(name);

  if (!builds) return live ? [`${name} exists, but no release mentions it.`] : [];
  const now = new Date();
  if (!live) {
    const isDeletedOnPurpose = builds.at(-1)?.retiresAt !== undefined;
    const isNew = builds.length === 1 && builds[0]?.release === release.number;
    const mayStillCome = isNew && now < new Date(release.settlesAt);
    return isDeletedOnPurpose || mayStillCome ? [] : [`${name} is gone.`];
  }

  const problems = compare(name, live.versions, live.aliases, builds, now);

  // Whoever swaps the code and puts it back within seconds has left nothing to see in the function,
  // but the record of the call still says what was there.
  const made = change && versionIn(change);
  const wrong = made && whatIsWrong(made, builds, now);
  if (wrong && !live.versions.some((version) => version.code === made.code && whatIsWrong(version, builds, now))) {
    problems.push(`${name} was changed and is back to normal. In between, it ran ${wrong}`);
  }
  return problems;
}

/** Everything AWS knows about a function, or nothing if it doesn't exist. */
async function read(name: string): Promise<{ versions: LiveVersion[]; aliases: Alias[] } | undefined> {
  try {
    const versions = await everyPage(async (Marker) => {
      const page = await lambda.send(new ListVersionsByFunctionCommand({ FunctionName: name, Marker }));
      return { items: page.Versions ?? [], next: page.NextMarker };
    });
    const aliases = await everyPage(async (Marker) => {
      const page = await lambda.send(new ListAliasesCommand({ FunctionName: name, Marker }));
      return { items: page.Aliases ?? [], next: page.NextMarker };
    });
    return { versions: versions.map(toLiveVersion), aliases: aliases.map(toAlias) };
  } catch (error) {
    if ((error as Error).name === "ResourceNotFoundException") return undefined;
    throw error;
  }
}

const toLiveVersion = (from: FunctionConfiguration): LiveVersion => ({
  version: from.Version ?? "$LATEST",
  code: from.CodeSha256 ?? "",
  handler: from.Handler ?? "",
  runtime: from.Runtime ?? "",
  role: from.Role ?? "",
  layers: (from.Layers ?? []).map((layer) => layer.Arn ?? ""),
  environment: toEnvironment(from),
});

const toEnvironment = ({ Environment: from }: FunctionConfiguration): Environment =>
  from?.Error ? { unreadable: from.Error.ErrorCode ?? "unknown error" } : { variables: from?.Variables ?? {} };

const toAlias = (from: AliasConfiguration): Alias => ({
  name: from.Name ?? "",
  versions: [from.FunctionVersion ?? "", ...Object.keys(from.RoutingConfig?.AdditionalVersionWeights ?? {})],
});

const releases: Store = {
  async list() {
    const files: StoredFile[] = [];
    let KeyMarker: string | undefined;
    let VersionIdMarker: string | undefined;
    do {
      const page = await s3.send(
        new ListObjectVersionsCommand({ Bucket: RELEASES_BUCKET, Prefix: PREFIX, KeyMarker, VersionIdMarker }),
      );
      for (const [listed, deleteMarker] of [[page.Versions, false], [page.DeleteMarkers, true]] as const) {
        for (const { Key = "", VersionId = "", LastModified } of listed ?? []) {
          files.push({ key: Key, versionId: VersionId, writtenAt: LastModified?.toISOString() ?? "", deleteMarker });
        }
      }
      KeyMarker = page.IsTruncated ? page.NextKeyMarker : undefined;
      VersionIdMarker = page.NextVersionIdMarker;
    } while (KeyMarker);
    return files;
  },
  async read(Key, VersionId) {
    const file = await s3.send(new GetObjectCommand({ Bucket: RELEASES_BUCKET, Key, VersionId }));
    return (await file.Body?.transformToString()) ?? "";
  },
};

async function everyPage<Item>(
  load: (marker: string | undefined) => Promise<{ items: Item[]; next: string | undefined }>,
): Promise<Item[]> {
  const all: Item[] = [];
  let marker: string | undefined;
  do {
    const page = await load(marker);
    all.push(...page.items);
    marker = page.next;
  } while (marker);
  return all;
}

async function report(problems: string[], change: Change | undefined): Promise<void> {
  for (const problem of problems) console.log(problem);
  const shown = problems.slice(0, 100).map((problem) => `- ${problem}`);
  if (problems.length > shown.length) shown.push(`- ${problems.length - shown.length} more are in the log.`);
  const cause = change ? `Seen after ${describe(change)}.` : "Seen in the regular check.";
  await sns.send(
    new PublishCommand({
      TopicArn: TOPIC_ARN,
      Subject: `Tamper alarm: ${problems.length} ${problems.length === 1 ? "problem" : "problems"}`,
      Message: [...shown, "", cause].join("\n"),
    }),
  );
}
