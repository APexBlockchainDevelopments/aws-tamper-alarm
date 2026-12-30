import { openRelease, type Release } from "./release.ts";

/** One version of one file in the bucket, or the marker S3 leaves when a file is deleted. */
export interface StoredFile {
  key: string;
  versionId: string;
  writtenAt: string;
  deleteMarker: boolean;
}

export interface Store {
  /** Every version of every file, and of each file the newest version first, as S3 lists them. */
  list(): Promise<StoredFile[]>;
  read(key: string, versionId: string): Promise<string>;
}

export interface NewestRelease {
  release?: Release;
  /** What somebody did to the bucket since that release, in plain words. */
  tampering: string[];
  /** The number for the next release: the first one above it that no file has taken. */
  next: number;
}

export const PREFIX = "releases/";

export const releaseKey = (number: number): string => `${PREFIX}${String(number).padStart(8, "0")}.json`;

/** The number in a file name, or 0 for a name that this program would never write. */
function numberOf(key: string): number {
  const number = Number(/(\d+)\.json$/.exec(key)?.[1] ?? 0);
  return key === releaseKey(number) ? number : 0;
}

/**
 * Finds the newest release that your key signed, whatever else is in the bucket.
 *
 * Every release has its own number and file, and S3 keeps every version of a file. So a release
 * that was deleted or overwritten is still there. A forged one, or one that can't be read, is
 * reported and the search goes on below it: planting a bad file must not blind the alarm.
 */
export async function newestRelease(store: Store, publicKey: string): Promise<NewestRelease> {
  const files = new Map<number, StoredFile[]>();
  for (const file of await store.list()) {
    const number = numberOf(file.key);
    if (number > 0) files.set(number, [...(files.get(number) ?? []), file]);
  }
  const firstFreeAbove = (number: number): number => (files.has(number + 1) ? firstFreeAbove(number + 1) : number + 1);
  const tampering: string[] = [];

  for (const number of [...files.keys()].sort((a, b) => b - a)) {
    const all = files.get(number) ?? [];
    const original = all.filter((file) => !file.deleteMarker).at(-1);
    if (!original) {
      tampering.push(`Release ${number} was deleted, and nothing is left of it.`);
      continue;
    }
    const content = await store.read(original.key, original.versionId);
    try {
      const release = openRelease(content, number, publicKey);
      for (const file of all.filter((other) => other !== original)) {
        const what = file.deleteMarker ? "deleted" : "overwritten";
        tampering.push(`Release ${number} was ${what} in the bucket at ${file.writtenAt}. The original is still used here.`);
      }
      return { release, tampering, next: firstFreeAbove(number) };
    } catch (error) {
      tampering.push(`${original.key}, written at ${original.writtenAt}, can't be trusted: ${(error as Error).message}.`);
    }
  }
  tampering.push("There is no signed release, so nothing can be checked.");
  return { tampering, next: firstFreeAbove(0) };
}
