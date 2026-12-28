import { useState } from "react";
import { useSearchParams } from "react-router";

import { PageHeader, Tabs } from "#ui";

import { Adoption } from "./Adoption";
import { emptyDraft } from "./AdoptionForm";
import { Compared } from "./Compared";
import { Restored } from "./Restored";
import { useTexts } from "./texts";

type View = "adoption" | "comparison";

/** Whether the keys are where the catalogue says, and what to do with those that no object has. */
export function ComparisonScreen() {
  const t = useTexts();
  const [address, setAddress] = useSearchParams();
  const [draft, setDraft] = useState(emptyDraft);
  const show = (view: View) => {
    setAddress((now) => {
      now.set("view", view);
      return now;
    });
  };
  const adopt = (key: string) => {
    setDraft((before) => ({
      ...before,
      which: "some",
      keys: before.keys.includes(key) ? before.keys : [...before.keys, key],
    }));
    show("adoption");
  };
  return (
    <>
      <PageHeader title={t.title} description={t.description} />
      <Restored />
      <Tabs<View>
        label={t.parts}
        value={address.get("view") === "adoption" ? "adoption" : "comparison"}
        onChange={show}
        tabs={[
          { value: "comparison", label: t.title, content: <Compared onAdopt={adopt} /> },
          {
            value: "adoption",
            label: t.adoption,
            content: <Adoption draft={draft} onDraft={setDraft} />,
          },
        ]}
      />
    </>
  );
}
