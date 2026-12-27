import { EmptyState, PageHeader } from "#ui";

export function AuditScreen() {
  return (
    <>
      <PageHeader title="Audit trail" description="Who asked for what, when, and how it ended." />
      <EmptyState
        title="This screen is not built yet"
        description="What it will have is what the line above says."
      />
    </>
  );
}
