import { QueryClientProvider } from "@tanstack/react-query";
import { type ReactNode, useEffect, useState } from "react";

import { newQueryClient } from "./queries";
import { whenSignedOut } from "./request";
import { forget } from "./session";

/** What the hooks of #api need over them. When any call says that nobody is signed in, everything is forgotten here. */
export function ApiProvider({ children }: { children: ReactNode }) {
  const [client] = useState(newQueryClient);
  useEffect(
    () =>
      whenSignedOut(() => {
        forget(client, true);
      }),
    [client],
  );
  return <QueryClientProvider client={client}>{children}</QueryClientProvider>;
}
