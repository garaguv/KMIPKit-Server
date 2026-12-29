import { useState } from "react";

import type { GalleryEntry } from "../gallery";
import { Icon } from "../Icon/Icon";
import { SegmentedControl } from "./SegmentedControl";

function Sample() {
  const [value, setValue] = useState<"hour" | "day">("hour");
  return (
    <SegmentedControl
      label="Shown"
      value={value}
      onChange={setValue}
      options={[
        { value: "hour", label: "The last hour", mark: <Icon name="metrics" /> },
        { value: "day", label: "Today" },
      ]}
    />
  );
}

export const gallery: GalleryEntry = {
  component: "SegmentedControl",
  about:
    "One of two to four short words, all in sight, that changes the page at once. With more, or in a form, a Select; if each has to be explained, a RadioGroup.",
  samples: [{ title: "With a mark and without", show: () => <Sample /> }],
};
