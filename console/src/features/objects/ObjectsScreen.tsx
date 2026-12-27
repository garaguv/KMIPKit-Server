import { EmptyState, PageHeader } from "#ui";

export function ObjectsScreen() {
  return (
    <>
      <PageHeader
        title="Objects"
        description="Every object the server keeps, with its attributes, its state and its links."
      />
      <EmptyState
        title="This screen is not built yet"
        description="What it will have is what the line above says."
      />
    </>
  );
}
