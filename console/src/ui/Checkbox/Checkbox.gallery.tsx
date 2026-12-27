import { useState } from "react";

import type { GalleryEntry } from "../gallery";
import { Stack } from "../Stack/Stack";
import { Checkbox } from "./Checkbox";

function Samples() {
  const [checked, setChecked] = useState(true);
  return (
    <Stack gap="medium">
      <Checkbox label="Only those that wait" checked={checked} onChange={setChecked} />
      <Checkbox
        label="Destroyed objects too"
        hint="They have no material, and their attributes stay."
        checked={checked}
        onChange={setChecked}
      />
      <Checkbox
        label="I have a copy"
        error="Nothing is done without one."
        checked={false}
        onChange={setChecked}
      />
      <Checkbox label="Not now" disabled checked={checked} onChange={setChecked} />
    </Stack>
  );
}

export const gallery: GalleryEntry = {
  component: "Checkbox",
  about: "Yes or no, that counts when its form is sent. What counts at once is a Switch.",
  samples: [{ title: "Its states", show: () => <Samples /> }],
};
