import { useSession } from "#api";
import { EmptyState, KeyValueList, PageHeader, Section } from "#ui";

export function OverviewScreen() {
  const { product } = useSession();
  return (
    <>
      <PageHeader
        title="Overview"
        description="Whether the server can serve, and what needs a look."
      />
      <Section title="The server">
        <KeyValueList
          items={[
            { label: "Product", value: product.name },
            { label: "Version", value: product.version },
            { label: "Built on", value: product.built_on },
          ]}
        />
      </Section>
      <EmptyState
        title="The rest of this screen is not built yet"
        description="How the server, its catalogue and its backend are will be here."
      />
    </>
  );
}
