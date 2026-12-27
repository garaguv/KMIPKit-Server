import { EmptyState, PageHeader } from "#ui";

export function JournalScreen() {
  return (
    <>
      <PageHeader
        title="Journal"
        description="What changes in two places at once, and what of it is waiting to be finished."
      />
      <EmptyState
        title="This screen is not built yet"
        description="What it will have is what the line above says."
      />
    </>
  );
}
