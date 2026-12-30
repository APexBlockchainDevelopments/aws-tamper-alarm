import { readFileSync, writeFileSync } from "node:fs";
import { crc32 } from "node:zlib";
import { sha256 } from "../src/release.ts";

// Writes the zip by hand, so that everybody who builds this gets the same bytes: files in a fixed
// order, one fixed date, no compression. If the hash below is the CodeSha256 that AWS shows for the
// alarm, the alarm runs exactly this source.

const SOURCE = "dist/src/";
const FILES = ["alarm.js", "cloudtrail.js", "compare.js", "release.js", "store.js"];
const TARGET = "dist/alarm.zip";
const JANUARY_1980 = 0x21;
const READABLE_BY_ALL = 0o100644 * 0x10000;

const files: [name: string, content: Buffer][] = [
  ...FILES.map((name): [string, Buffer] => [name, readFileSync(SOURCE + name)]),
  ["package.json", Buffer.from('{"type":"module"}\n')],
];

const entries: Buffer[] = [];
const directory: Buffer[] = [];
let offset = 0;

for (const [name, content] of files) {
  // The fields that a file's own header and its line in the directory have in common.
  const common = Buffer.alloc(26);
  common.writeUInt16LE(20, 0);
  common.writeUInt16LE(JANUARY_1980, 8);
  common.writeUInt32LE(crc32(content), 10);
  common.writeUInt32LE(content.length, 14);
  common.writeUInt32LE(content.length, 18);
  common.writeUInt16LE(Buffer.byteLength(name), 22);

  const entry = Buffer.concat([Buffer.from("PK\x03\x04"), common, Buffer.from(name), content]);
  entries.push(entry);

  const start = Buffer.from([...Buffer.from("PK\x01\x02"), 20, 3]);
  const rest = Buffer.alloc(14);
  rest.writeUInt32LE(READABLE_BY_ALL, 6);
  rest.writeUInt32LE(offset, 10);
  directory.push(Buffer.concat([start, common, rest, Buffer.from(name)]));
  offset += entry.length;
}

const listing = Buffer.concat(directory);
const end = Buffer.alloc(22);
end.write("PK\x05\x06");
end.writeUInt16LE(files.length, 8);
end.writeUInt16LE(files.length, 10);
end.writeUInt32LE(listing.length, 12);
end.writeUInt32LE(offset, 16);

const zip = Buffer.concat([...entries, listing, end]);
writeFileSync(TARGET, zip);
console.log(`${TARGET}  CodeSha256 ${sha256(zip, "base64")}`);
