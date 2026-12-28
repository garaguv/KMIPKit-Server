import { useState } from "react";

import type { GalleryEntry } from "../gallery";
import { Stack } from "../Stack/Stack";
import { FingerprintInput } from "./FingerprintInput";

function Samples() {
  const [value, setValue] = useState(
    "b2db06dc38aa0314f6b426c1ea79f7d2763985d231bfb84ed22a90a5977a6e1a",
  );
  return (
    <Stack>
      <FingerprintInput
        label="SHA-256"
        hint="That certificate and no other."
        value={value}
        onChange={setValue}
      />
      <FingerprintInput label="It is not whole" value="5F:2A:91" onChange={setValue} />
      <FingerprintInput label="Not now" disabled value={value} onChange={setValue} />
    </Stack>
  );
}

export const gallery: GalleryEntry = {
  component: "FingerprintInput",
  about:
    "The SHA-256 of a certificate or of a file: written, or made in the browser from the file. To see what the certificate is, or to send it, it is a PemInput.",
  samples: [{ title: "Its states", show: () => <Samples /> }],
};
