import { EmptyState, PageHeader } from "#ui";

import { useTexts } from "./texts";

export function ConfigurationScreen() {
  const t = useTexts();
  return (
    <>
      <PageHeader title={t.title} description={t.description} />
      <EmptyState title={t.soon.title} description={t.soon.description} />
    </>
  );
}
