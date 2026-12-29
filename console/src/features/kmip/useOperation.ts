import { useEffect, useState } from "react";

import { whenForgotten } from "#lib/forgotten";
import type { KmipValues } from "#lib/kmip";

import { ApiError, KmipError, type AskKmip, useAskKmip } from "#api";

/** What became of what was asked. They are different things, and `Fate` draws them. */
export type Outcome =
  | { kind: "waiting" }
  | { kind: "done"; answer: KmipValues }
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
export function useOperation(read: (answer: KmipValues) => KmipValues = (answer) => answer) {
  const send = useAskKmip();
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
    /** What of it the server could not read, and where: for the form to say it at each control. */
    wrong:
      outcome?.kind === "notDone" && outcome.error instanceof ApiError
        ? outcome.error.problem?.errors
        : undefined,
    /**
     * Something of the form was changed: that it was not done goes away if it was for that, or if nobody knows for what. That
     * it is not known whether it was done stays, because it has to be looked at.
     */
    mended: (changed: object) => {
      if (outcome?.kind !== "refused" && outcome?.kind !== "notDone") return;
      const fields = fieldsOf(outcome);
      if (fields === undefined || fields.some((it) => it in changed)) setOutcome(undefined);
    },
    ask: async (...asked: Parameters<AskKmip>) => {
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

const says = (outcome: Outcome | undefined, what: RegExp) =>
  outcome?.kind === "refused" && what.test(outcome.error.message);

/** Whether KMIP refused it for the length of the key, as its message says: "HMAC-SHA256 of 7 bits", "the Cryptographic Length…". */
export const isOfLength = (outcome: Outcome | undefined) => says(outcome, /\b(length|bits)\b/i);

/** Whether it was refused because nobody says how to encrypt: "a Block Cipher Mode is needed: neither the request nor the key…". */
export const isOfMode = (outcome: Outcome | undefined) =>
  says(outcome, /\bBlock Cipher Mode is needed\b/i);

/** The values of the form of a new object that a refusal speaks of. Nothing, if it speaks of none that is known here. */
const fieldsOf = (outcome: Outcome) =>
  isOfLength(outcome)
    ? ["algorithm", "length", "bytes", "pem"]
    : says(outcome, /\bName\b/)
      ? ["name", "privateName", "publicName"]
      : undefined;
