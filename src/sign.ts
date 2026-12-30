import { readFileSync } from "node:fs";
import { parseArgs } from "node:util";
import { Aws, type SignerConfig } from "./aws-cli.ts";
import { nextRelease } from "./next-release.ts";
import { isSigned, sha256 } from "./release.ts";
import { newestRelease, releaseKey } from "./store.ts";
import { readTerraform } from "./terraform.ts";

const USAGE = `Signs the functions in a Terraform plan, so that the alarm knows them.

  terraform show -json tfplan | node dist/src/sign.js tamper-alarm.json

  --grace <minutes>  how long the builds this replaces may stay in use (default 60)
  --reviewed         sign despite the warnings, because somebody has looked at them
`;

async function main(): Promise<number> {
  const { values, positionals } = parseArgs({
    allowPositionals: true,
    options: { grace: { type: "string", default: "60" }, reviewed: { type: "boolean", default: false } },
  });
  const grace = Number(values.grace);
  if (positionals.length !== 1 || !Number.isInteger(grace) || grace < 0) {
    console.error(USAGE);
    return 1;
  }

  const config = JSON.parse(readFileSync(positionals[0]!, "utf8")) as SignerConfig;
  const aws = new Aws(config);
  const plan = readTerraform(readFileSync(0, "utf8"), config);
  for (const reason of plan.notCovered) console.log(`Not covered: ${reason}`);

  const { release: previous, tampering, next } = await newestRelease(aws, config.publicKey);
  const isFirst = !previous && next === 1;
  const warnings = [...plan.warnings, ...(isFirst ? [] : tampering)];
  if (warnings.length > 0) {
    console.error(["Look at this first:", ...warnings.map((warning) => `  ${warning}`)].join("\n"));
    if (!values.reviewed) {
      console.error("Nothing was signed. If you know where it comes from, run this again with --reviewed.");
      return 2;
    }
  }

  const shipped = plan.functions.map(({ zip, ...rest }) => ({ ...rest, code: sha256(readFileSync(zip), "base64") }));
  const { release, changes } = nextRelease(previous, next, shipped, plan.deleted, new Date(), grace);
  if (changes.length === 0 && tampering.length === 0) {
    console.log(`Nothing new to sign. Release ${previous?.number} covers this.`);
    return 0;
  }

  const body = JSON.stringify(release);
  const signature = await aws.sign(body);
  if (!isSigned(body, signature, config.publicKey)) {
    throw new Error("The signature doesn't fit the public key in the config, so the alarm would refuse it.");
  }
  await aws.create(releaseKey(release.number), JSON.stringify({ body, signature }));

  console.log(`Signed release ${release.number}`);
  for (const change of changes) console.log(`  ${change}`);
  return 0;
}

try {
  process.exitCode = await main();
} catch (error) {
  console.error((error as Error).message);
  process.exitCode = 1;
}
