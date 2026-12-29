import {
  type KmipItem,
  kmipLooks,
  kmipPayload,
  type KmipReply,
  kmipReply,
  kmipRequest,
  type KmipValues,
} from "#lib/kmip";

import { api, type Input } from "./calls";
import { useAskAgain, useKept } from "./queries";
import { ApiError } from "./request";

/** An operation of KMIP that was not done, though the server answered: it is said as any other failure. */
export class KmipError extends Error {
  override readonly name = "KmipError";
  /** The *Result Status*: `OperationFailed`. */
  readonly status: string;
  /** The *Result Reason*, as the standard writes it: `PermissionDenied`. The status, if there is none. */
  readonly code: string;

  constructor({ status, reason, message = "" as never }: KmipReply) {
    super(message);
    this.status = status;
    this.code = reason ?? status;
  }
}

/** What an operation gives. It may have a secret: whoever asked for it shows it, or saves it, and does not keep it. */
export interface KmipAnswer {
  /** Its payload, as plain values. */
  values: KmipValues;
  /** The same as it came, for who shows it whole. */
  payload: KmipItem[];
}

export type SendKmip = (
  operation: string,
  values: KmipValues,
  version?: Input<"describeKmip">["version"],
) => Promise<KmipAnswer>;

/**
 * Gives the function that asks for an operation of KMIP, as who is signed in. What is sent and what comes back
 * may have a key: they go from the screen to the request and back, and nowhere else. If KMIP refuses it, it
 * fails with a `KmipError`.
 */
export function useSendKmip(): SendKmip {
  const kept = useKept();
  const askAgain = useAskAgain();
  return async (operation, values, version = "3.0") => {
    const kmip = await kept("describeKmip", { version });
    const reply = kmipReply(await api.sendKmip(kmipRequest(kmip, operation, values)));
    if (reply === undefined) throw new ApiError(200, "unexpected_answer");
    if (reply.status !== "Success") throw new KmipError(reply);
    // What only looks or uses a key leaves the lists as they were, with the pages that somebody asked for.
    askAgain(["getObject", ...(kmipLooks.has(operation) ? [] : (["listObjects"] as const))]);
    return { values: kmipPayload(kmip, operation, reply.payload), payload: reply.payload };
  };
}
