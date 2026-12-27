import { useState } from "react";

import type { GalleryEntry } from "../gallery";
import { Stack } from "../Stack/Stack";
import { DateTimeInput } from "./DateTimeInput";

function Samples() {
  const [value, setValue] = useState<string | undefined>("2026-12-27T18:20:33Z");
  return (
    <Stack>
      <DateTimeInput
        label="Activation Date"
        hint="From then on the key may be used."
        value={value}
        onChange={setValue}
      />
      <DateTimeInput label="With none" value={undefined} onChange={setValue} />
      <DateTimeInput label="Not now" disabled value={value} onChange={setValue} />
    </Stack>
  );
}

export const gallery: GalleryEntry = {
  component: "DateTimeInput",
  about:
    "A date and an hour. It takes and gives an instant in UTC, as the contract writes it, and says it in the language of the page and in the time of whoever looks.",
  samples: [{ title: "Its states", show: () => <Samples /> }],
};
