import { useState } from "react";

import type { GalleryEntry } from "../gallery";
import { Stack } from "../Stack/Stack";
import { Switch } from "./Switch";

function Samples() {
  const [checked, setChecked] = useState(true);
  return (
    <Stack gap="medium">
      <Switch label="Only what differs" checked={checked} onChange={setChecked} />
      <Switch
        label="The default values too"
        hint="The settings nobody wrote."
        checked={!checked}
        onChange={(value) => {
          setChecked(!value);
        }}
      />
      <Switch label="Not now" disabled checked={checked} onChange={setChecked} />
    </Stack>
  );
}

export const gallery: GalleryEntry = {
  component: "Switch",
  about: "On or off, that counts at once. What waits for its form to be sent is a Checkbox.",
  samples: [{ title: "Its states", show: () => <Samples /> }],
};
