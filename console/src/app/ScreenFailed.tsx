import { useRouteError } from "react-router";

import { ErrorState, PageHeader } from "#ui";

import { useTexts } from "./texts";

/** In the place of a screen that broke while it was being drawn. */
export function ScreenFailed() {
  const t = useTexts();
  const error = useRouteError();
  return (
    <>
      <PageHeader title={t.screenBroken.title} />
      <ErrorState
        title={t.screenBroken.why}
        error={error instanceof Error ? error : new Error(String(error))}
      />
    </>
  );
}
