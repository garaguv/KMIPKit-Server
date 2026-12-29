import { useState } from "react";
import { useSearchParams } from "react-router";

import { NotTaken, PageHeader, Tabs } from "#ui";

import { Chain } from "./Chain";
import { type Draft, Lines } from "./Lines";
import { useTexts } from "./texts";

/** What happened, and whether what is written of it is whole. The part that is not seen asks for nothing. */
export function AuditScreen() {
  const t = useTexts();
  const [address, setAddress] = useSearchParams();
  const [draft, setDraft] = useState<Draft>();
  return (
    <>
      <PageHeader title={t.title} description={t.description} />
      <NotTaken takes={{ view: ["lines", "chain"] }} />
      <Tabs
        label={t.parts}
        value={address.get("view") === "chain" ? "chain" : "lines"}
        onChange={(view) => {
          setAddress((now) => {
            now.set("view", view);
            return now;
          });
        }}
        tabs={[
          {
            value: "lines",
            label: t.lines.title,
            content: <Lines draft={draft} onDraft={setDraft} />,
          },
          { value: "chain", label: t.chain, content: <Chain /> },
        ]}
      />
    </>
  );
}
