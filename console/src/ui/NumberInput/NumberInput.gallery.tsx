import { useState } from "react";

import type { GalleryEntry } from "../gallery";
import { Stack } from "../Stack/Stack";
import { NumberInput } from "./NumberInput";

function Samples() {
  const [value, setValue] = useState<number | undefined>(32);
  const [time, setTime] = useState<number | undefined>(900);
  const [size, setSize] = useState<number | undefined>(1_048_576);
  return (
    <Stack>
      <NumberInput
        label="Deepest nesting"
        hint="Of the structures in a request."
        minimum={1}
        maximum={128}
        otherwise={32}
        value={value}
        onChange={setValue}
      />
      <NumberInput
        label="Longest wait"
        kind="duration"
        minimum={1}
        maximum={86_400}
        value={time}
        onChange={setTime}
      />
      <NumberInput
        label="Largest request"
        kind="size"
        minimum={1}
        maximum={null}
        otherwise={1_048_576}
        value={size}
        onChange={setSize}
      />
      <NumberInput label="Length" unit="bits" value={value} onChange={setValue} />
      <NumberInput
        label="Out of its limits"
        minimum={1}
        maximum={10}
        value={500}
        onChange={setValue}
      />
      <NumberInput label="Not now" kind="duration" disabled value={time} onChange={setTime} />
    </Stack>
  );
}

export const gallery: GalleryEntry = {
  component: "NumberInput",
  about:
    "A whole number. With the kind `duration` it takes and gives seconds, and with `size` bytes, and a person writes them in the unit that says them best.",
  samples: [{ title: "Its kinds and its states", show: () => <Samples /> }],
};
