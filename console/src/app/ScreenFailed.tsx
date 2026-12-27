import { useRouteError } from "react-router";

import { ErrorState, PageHeader } from "#ui";

/** In the place of a screen that broke while it was being drawn. */
export function ScreenFailed() {
  const error = useRouteError();
  return (
    <>
      <PageHeader title="This screen broke" />
      <ErrorState
        title="Could not draw this screen: load the page again, or go to another"
        error={error instanceof Error ? error : new Error(String(error))}
      />
    </>
  );
}
