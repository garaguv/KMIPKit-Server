import { useState } from "react";

import { Card, PageHeader, Section, Select } from "#ui";
import { entries, Example } from "#ui/gallery";

const all = "all";

/** Every component of #ui, in its variants and its states. Only in the development build. */
export function GalleryScreen() {
  const [chosen, setChosen] = useState<string>(all);
  return (
    <>
      <PageHeader
        title="Components"
        description="What the screens are made of. If something is missing it is added here, for every screen."
      />
      <Select
        label="Component"
        options={[
          { value: all, label: "All of them" },
          ...entries.map(({ component }) => ({ value: component, label: component })),
        ]}
        value={chosen}
        onChange={setChosen}
      />
      {entries
        .filter(({ component }) => chosen === all || chosen === component)
        .map(({ component, about, samples }) => (
          <Section key={component} title={component} description={about}>
            {samples.map(({ title, page, show: Show }) => (
              <Card key={title} title={title} level={3}>
                <Example page={page}>
                  <Show />
                </Example>
              </Card>
            ))}
          </Section>
        ))}
    </>
  );
}
