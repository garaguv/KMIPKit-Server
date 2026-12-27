import { EmptyState, PageHeader } from "#ui";

export function ClientsScreen() {
  return (
    <>
      <PageHeader
        title="Clients"
        description="Who may connect to the server, with which certificate and for what."
      />
      <EmptyState
        title="This screen is not built yet"
        description="What it will have is what the line above says."
      />
    </>
  );
}
