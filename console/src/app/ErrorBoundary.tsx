import { Component, type ReactNode } from "react";

import { ErrorState, PlainPage } from "#ui";

import { useTexts } from "./texts";

/** The last resort: what breaks outside of a screen, so that the page is not left empty. */
export class ErrorBoundary extends Component<{ children: ReactNode }, { error?: unknown }> {
  override state: { error?: unknown } = {};

  static getDerivedStateFromError(error: unknown) {
    return { error };
  }

  override render() {
    if (!("error" in this.state)) return this.props.children;
    return <Broken error={this.state.error} />;
  }
}

function Broken({ error }: { error: unknown }) {
  const t = useTexts();
  return (
    <PlainPage title={t.broken.title}>
      <ErrorState
        title={t.broken.page}
        error={error instanceof Error ? error : new Error(String(error))}
      />
    </PlainPage>
  );
}
