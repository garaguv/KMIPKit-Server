import { useState } from "react";

import { type KmipAnswer, type SendKmip, useSendKmip } from "#api";

/** An operation and what it gave the last time, which goes away as soon as it is asked for again. If KMIP refuses it, it fails. */
export function useOperation() {
  const send = useSendKmip();
  const [answer, setAnswer] = useState<KmipAnswer>();
  return {
    answer,
    ask: async (...asked: Parameters<SendKmip>) => {
      setAnswer(undefined);
      setAnswer(await send(...asked));
    },
  };
}
