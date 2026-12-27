import { Component, type ReactNode } from "react";

import { ErrorState, PlainPage } from "#ui";

/** The last resort: what breaks outside of a screen, so that the page is not left empty. */
export class ErrorBoundary extends Component<{ children: ReactNode }, { error?: unknown }> {
  override state: { error?: unknown } = {};

  static getDerivedStateFromError(error: unknown) {
    return { error };
  }

  override render() {
    if (!("error" in this.state)) return this.props.children;
    const { error } = this.state;
    return (
      <PlainPage title="The console broke">
        <ErrorState
          title="Could not draw the page: load it again"
          error={error instanceof Error ? error : new Error(String(error))}
        />
      </PlainPage>
    );
  }
}
