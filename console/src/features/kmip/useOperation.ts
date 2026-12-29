import { useState } from "react";

import { ApiError, type KmipAnswer, KmipError, type SendKmip, useSendKmip } from "#api";

/** What became of what was asked. The four are different things, and `Fate` draws them. */
export type Outcome =
  | { kind: "waiting" }
  | { kind: "done"; answer: KmipAnswer }
  /** KMIP answered, and did not do it. */
  | { kind: "refused"; error: KmipError }
  /** Nobody answered, or the server failed on the way: it may have been done all the same. */
  | { kind: "silent"; error: ApiError };

/** Whether a failure leaves unknown if it was done. Any other of the API is said before KMIP has it. */
const isSilence = (error: unknown): error is ApiError =>
  error instanceof ApiError &&
  (error.status === 0 || error.status >= 500 || error.code === "unexpected_answer");

/**
 * An operation, and what became of it the last time. `ask` gives the answer, or nothing if there is none to give. It
 * fails only with what never got to KMIP, for its form to say it.
 *
 * `read` takes the answer before it is kept here, for what of it may not be kept.
 */
export function useOperation(read: (answer: KmipAnswer) => KmipAnswer = (answer) => answer) {
  const send = useSendKmip();
  const [outcome, setOutcome] = useState<Outcome>();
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
        else {
          setOutcome(undefined);
          throw error;
        }
        return undefined;
      }
    },
  };
}
