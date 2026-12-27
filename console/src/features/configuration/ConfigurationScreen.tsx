import { EmptyState, PageHeader } from "#ui";

export function ConfigurationScreen() {
  return (
    <>
      <PageHeader
        title="Configuration"
        description="Every setting of the server: what it does, its value, and what it would be."
      />
      <EmptyState
        title="This screen is not built yet"
        description="What it will have is what the line above says."
      />
    </>
  );
}
