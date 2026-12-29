import { kmipJson, kmipLooks, type KmipValues } from "#lib/kmip";

import { api, type Input } from "./calls";
import { useAskAgain } from "./queries";
import { ApiError } from "./request";

/** An operation that KMIP did not do: it is said as any other failure. */
export class KmipError extends Error {
  override readonly name = "KmipError";
  /** The *Result Status*. A request of one operation has no other than this when it is refused. */
  readonly status = "OperationFailed";
  /** The *Result Reason*, as the standard writes it: `PermissionDenied`. */
  readonly code: string;

  constructor({ code, problem }: ApiError) {
    super(problem?.detail);
    this.code = problem?.reason ?? code;
  }
}

/** Does an operation, and gives the fields of its answer. */
export type AskKmip = (
  operation: string,
  values: KmipValues,
  version?: Input<"askKmip">["version"],
) => Promise<KmipValues>;

/**
 * Gives the function that asks for an operation of KMIP, as who is signed in. What is sent and what comes back
 * may have a key: they go from the screen to the request and back, and nowhere else, and whoever asked for it shows
 * it, or saves it, and does not keep it. If KMIP refuses it, it fails with a `KmipError`.
 */
export function useAskKmip(): AskKmip {
  const askAgain = useAskAgain();
  return async (operation, values, version) => {
    const body = kmipJson(values) as Input<"askKmip">["body"];
    let answer: unknown;
    try {
      answer = await api.askKmip({ operation, version, body });
    } catch (error) {
      throw error instanceof ApiError && error.code === "kmip_refused"
        ? new KmipError(error)
        : error;
    }
    if (typeof answer !== "object" || answer === null || Array.isArray(answer))
      throw new ApiError(200, "unexpected_answer");
    // What only looks or uses a key leaves the lists as they were, with the pages that somebody asked for.
    askAgain(["getObject", ...(kmipLooks.has(operation) ? [] : (["listObjects"] as const))]);
    return answer as KmipValues;
  };
}
