import { useState } from "react";

import type { GalleryEntry } from "../gallery";
import { Text } from "../Text/Text";
import { Tabs } from "./Tabs";

type Part = "attributes" | "links" | "trail";

function Sample() {
  const [part, setPart] = useState<Part>("attributes");
  return (
    <Tabs
      label="Parts of the object"
      value={part}
      onChange={setPart}
      tabs={[
        { value: "attributes", label: "Attributes", content: <Text>Its attributes.</Text> },
        { value: "links", label: "Links (2)", content: <Text>What it is tied to.</Text> },
        { value: "trail", label: "Audit trail", content: <Text>What was done with it.</Text> },
      ]}
    />
  );
}

export const gallery: GalleryEntry = {
  component: "Tabs",
  about:
    "The parts of one thing, when they do not fit one under another. What has a name in the navigation is a screen.",
  samples: [{ title: "Three parts of an object", show: () => <Sample /> }],
};
