import { useState } from "react";

import type { GalleryEntry } from "../gallery";
import { Stack } from "../Stack/Stack";
import { MaskInput } from "./MaskInput";

const bits = ["Sign", "Verify", "Encrypt", "Decrypt", "WrapKey", "UnwrapKey"];

function Samples() {
  const [value, setValue] = useState<string | undefined>("Encrypt|Decrypt");
  return (
    <Stack>
      <MaskInput label="Cryptographic Usage Mask" bits={bits} value={value} onChange={setValue} />
      <MaskInput label="Not now" disabled bits={bits} value={value} onChange={setValue} />
    </Stack>
  );
}

export const gallery: GalleryEntry = {
  component: "MaskInput",
  about:
    "A mask of KMIP: what a key may be used for. It takes and gives the names of the bits joined, as they go in a message.",
  samples: [{ title: "With two of them, and disabled", show: () => <Samples /> }],
};
