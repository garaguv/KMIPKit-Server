import { useEffect, useState } from "react";

import { whenForgotten } from "#lib/forgotten";

import { ApiError, type KmipAnswer, KmipError, type SendKmip, useSendKmip } from "#api";

/** What became of what was asked. They are different things, and `Fate` draws them. */
export type Outcome =
  | { kind: "waiting" }
  | { kind: "done"; answer: KmipAnswer }
  /** KMIP answered, and did not do it. */
  | { kind: "refused"; error: KmipError }
  /** The server says that it did not do it, before KMIP had it; or it never went out. */
  | { kind: "notDone"; error: unknown }
  /** Nobody answered, or nothing that can be read: it may have been done all the same. */
  | { kind: "silent"; error: ApiError };

/**
 * Whether a failure leaves unknown if it was done. Every problem of the contract is of what "was not done", whatever its
 * status is: only without one, because the time ran out, the connection was lost or something else answered, nobody knows.
 */
export const isSilence = (error: unknown): error is ApiError =>
  error instanceof ApiError && error.problem === undefined;

/**
 * An operation, and what became of it the last time. `ask` gives the answer, or nothing if there is none to give: it
 * never fails.
 *
 * `read` takes the answer before it is kept here, for what of it may not be kept.
 */
export function useOperation(read: (answer: KmipAnswer) => KmipAnswer = (answer) => answer) {
  const send = useSendKmip();
  const [outcome, setOutcome] = useState<Outcome>();
  // What came back may be a key, or what one protects.
  useEffect(
    () =>
      whenForgotten(() => {
        setOutcome(undefined);
      }),
    [],
  );
  return {
    outcome,
    ask: async (...asked: Parameters<SendKmip>) => {
      setOutcome({ kind: "waiting" });
      try {
        const answer = read(await send(...asked));
        setOutcome({ kind: "done", answer });
        return answer;
      } catch (error) {
        if (error instanceof KmipError) setOutcome({ kind: "refused", error });
        else if (isSilence(error)) setOutcome({ kind: "silent", error });
        else setOutcome({ kind: "notDone", error });
        return undefined;
      }
    },
  };
}

/** Whether KMIP refused it for the length of the key, as its message says: "HMAC-SHA256 of 7 bits", "the Cryptographic Length…". */
export const isOfLength = (outcome: Outcome | undefined) =>
  outcome?.kind === "refused" && /\b(length|bits)\b/i.test(outcome.error.message);
