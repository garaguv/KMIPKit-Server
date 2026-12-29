import { useState } from "react";

import type { GalleryEntry } from "../gallery";
import { Section } from "../Section/Section";
import { Text } from "../Text/Text";
import { TextInput } from "../TextInput/TextInput";
import { type Pane, Panes } from "./Panes";

function Sample({ begin }: { begin: string | undefined }) {
  const [value, setValue] = useState(begin);
  const [host, setHost] = useState("db.example.com");
  const panes: Pane[] = [
    {
      value: "listen",
      label: "Where, and as whom",
      note: "listen",
      content: (
        <Section level={4} title="Where, and as whom">
          <Text>Where the server listens.</Text>
        </Section>
      ),
    },
    {
      value: "catalogue",
      label: "PostgreSQL",
      note: "catalogue",
      marks: ["1 changed"],
      content: (
        <Section level={4} title="PostgreSQL">
          <TextInput label="Its name" required value={host} onChange={setHost} />
        </Section>
      ),
    },
  ];
  return (
    <Panes
      label="Groups"
      panes={panes}
      value={value}
      onChange={setValue}
      instead={<Text muted>Here is what was found in all of them.</Text>}
    />
  );
}

export const gallery: GalleryEntry = {
  component: "Panes",
  about:
    "Many parts of one thing, with their list at the side, which says where one is and what each has. What is written in one stays when another is looked at. Two to five parts are Tabs; what is seldom looked at is a Disclosure.",
  samples: [
    { title: "One is chosen", show: () => <Sample begin="catalogue" /> },
    { title: "None is, and something else is shown", show: () => <Sample begin={undefined} /> },
  ],
};
