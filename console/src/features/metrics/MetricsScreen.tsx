import { EmptyState, PageHeader } from "#ui";

export function MetricsScreen() {
  return (
    <>
      <PageHeader
        title="Metrics"
        description="How much the server is used, how long it takes, and what fails."
      />
      <EmptyState
        title="This screen is not built yet"
        description="What it will have is what the line above says."
      />
    </>
  );
}
