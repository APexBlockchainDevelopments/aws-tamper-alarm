import type { LiveVersion } from "./compare.ts";

/** The part of a CloudTrail record that matters here. */
export interface Change {
  eventSource: string;
  eventName: string;
  eventTime?: string;
  sourceIPAddress?: string;
  userIdentity?: { type?: string; arn?: string };
  /** Set when AWS refused the call. */
  errorCode?: string;
  requestParameters?: { functionName?: string; dryRun?: boolean } | null;
  responseElements?: {
    functionArn?: string;
    version?: string;
    codeSha256?: string;
    handler?: string;
    runtime?: string;
    role?: string;
    layers?: { arn: string }[];
  } | null;
}

/** The record inside an EventBridge event. The hourly run comes without one. */
export function changeIn(event: unknown): Change | undefined {
  const { detail, "detail-type": type } = (event ?? {}) as { detail?: Change; "detail-type"?: string };
  return type === "AWS API Call via CloudTrail" && detail ? detail : undefined;
}

/** AWS refused the call, or it was only a rehearsal. */
export const changedNothing = (change: Change): boolean =>
  change.errorCode !== undefined || change.requestParameters?.dryRun === true;

/**
 * The short name of the function that was changed.
 *
 * CloudTrail keeps the name the way the caller wrote it: shop, shop:live, 123456789012:function:shop
 * or the full ARN. Whoever filters on the short name misses the others.
 */
export function functionName(change: Change): string | undefined {
  const written = change.responseElements?.functionArn ?? change.requestParameters?.functionName ?? "";
  const parts = written.split(":");
  const marker = parts.indexOf("function");
  const name = marker > 0 ? parts[marker + 1] : parts[0];
  return name && /^[A-Za-z0-9_-]+$/.test(name) ? name : undefined;
}

/** The version this call created or changed, for the calls that say so. */
export function versionIn(change: Change): LiveVersion | undefined {
  const made = change.responseElements;
  if (!made?.codeSha256) return undefined;
  return {
    version: made.version ?? "$LATEST",
    code: made.codeSha256,
    handler: made.handler ?? "",
    runtime: made.runtime ?? "",
    role: made.role ?? "",
    layers: (made.layers ?? []).map((layer) => layer.arn),
    environment: { notRecorded: true },
  };
}

export function describe(change: Change): string {
  const who = change.userIdentity?.arn ?? change.userIdentity?.type ?? "somebody unknown";
  return `${change.eventName} by ${who} from ${change.sourceIPAddress ?? "an unknown address"} at ${change.eventTime ?? "an unknown time"}`;
}
