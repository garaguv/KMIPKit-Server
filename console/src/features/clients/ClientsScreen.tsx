import { PageHeader, Tabs } from "#ui";

import { ClientList } from "./ClientList";
import { DeniedList } from "./DeniedList";
import { useTexts } from "./texts";
import { usePart } from "./usePart";

/** The denied certificates are a part of this address and not one of their own: a client may be called "denied". */
export function ClientsScreen() {
  const t = useTexts();
  const [part, choose] = usePart(["enrolled", "denied"]);
  return (
    <>
      <PageHeader title={t.title} description={t.description} />
      <Tabs
        label={t.parts}
        value={part}
        onChange={choose}
        tabs={[
          { value: "enrolled", label: t.list.tab, content: <ClientList /> },
          { value: "denied", label: t.denied.tab, content: <DeniedList /> },
        ]}
      />
    </>
  );
}
