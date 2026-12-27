import { useState } from "react";

import type { GalleryEntry } from "../gallery";
import { Stack } from "../Stack/Stack";
import { Select } from "./Select";

const options = [
  { value: "all", label: "Any state" },
  { value: "active", label: "Active" },
  { value: "destroyed", label: "Destroyed" },
] as const;

function Samples() {
  const [value, setValue] = useState<(typeof options)[number]["value"]>("all");
  return (
    <Stack>
      <Select label="State" options={options} value={value} onChange={setValue} />
      <Select label="State" labelHidden options={options} value={value} onChange={setValue} />
      <Select
        label="State"
        error="There is none in this state."
        options={options}
        value={value}
        onChange={setValue}
      />
      <Select label="State" disabled options={options} value={value} onChange={setValue} />
    </Stack>
  );
}

export const gallery: GalleryEntry = {
  component: "Select",
  about: "One of a few known values.",
  samples: [
    { title: "With its label, with it hidden, with an error, disabled", show: () => <Samples /> },
  ],
};
