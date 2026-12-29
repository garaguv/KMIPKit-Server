import { type ComponentProps } from "react";
import { RouterProvider } from "react-router/dom";

import { ApiProvider } from "#api";
import { hasUnsaved, ToastProvider } from "#ui";

import { ErrorBoundary } from "./ErrorBoundary";
import { SessionGate } from "./SessionGate";

/** The whole page. The router is given: that of the browser, or that of a test. */
export function App({ router }: Pick<ComponentProps<typeof RouterProvider>, "router">) {
  return (
    <ErrorBoundary>
      <ApiProvider isWriting={hasUnsaved}>
        <ToastProvider>
          <SessionGate>
            <RouterProvider router={router} />
          </SessionGate>
        </ToastProvider>
      </ApiProvider>
    </ErrorBoundary>
  );
}
