import { useSession } from "#api";
import { EmptyState, KeyValueList, PageHeader, Section, Text } from "#ui";

import { useTexts } from "./texts";

export function OverviewScreen() {
  const t = useTexts();
  const { product } = useSession();
  return (
    <>
      <PageHeader title={t.title} description={t.description} />
      <Section title={t.server}>
        <KeyValueList
          items={[
            { label: t.product, value: product.name },
            { label: t.version, value: product.version },
            { label: t.builtOn, value: <Text fromServer>{product.built_on}</Text> },
          ]}
        />
      </Section>
      <EmptyState title={t.soon.title} description={t.soon.description} />
    </>
  );
}
