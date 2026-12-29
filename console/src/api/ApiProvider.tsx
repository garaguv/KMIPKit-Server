import { QueryClientProvider } from "@tanstack/react-query";
import { type ReactNode, useEffect, useState } from "react";

import { askAgain, newQueryClient } from "./queries";
import { whenSignedOut, whenSilent } from "./request";
import { forget } from "./session";

/** What the hooks of #api need over them. When any call says that nobody is signed in, everything is forgotten here. */
export function ApiProvider({
  children,
  isWriting,
}: {
  children: ReactNode;
  /** Whether something is written in the page and not sent: if the session ends then, it waits for who wrote it. */
  isWriting?: () => boolean;
}) {
  const [client] = useState(newQueryClient);
  useEffect(
    () =>
      whenSignedOut(() => {
        forget(client, true, isWriting);
      }),
    [client, isWriting],
  );
  // One question that nobody answers is enough to ask how the server is, and not to wait until it is time.
  useEffect(
    () =>
      whenSilent(() => {
        askAgain(client, ["getStatus"]);
      }),
    [client],
  );
  return <QueryClientProvider client={client}>{children}</QueryClientProvider>;
}
