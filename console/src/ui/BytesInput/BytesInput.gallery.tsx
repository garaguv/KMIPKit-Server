import { useState } from "react";

import type { GalleryEntry } from "../gallery";
import { Stack } from "../Stack/Stack";
import { BytesInput } from "./BytesInput";

function Samples() {
  const [value, setValue] = useState<string>();
  return (
    <Stack>
      <BytesInput
        label="Data"
        hint="What is going to be encrypted."
        value={value}
        onChange={setValue}
      />
      <BytesInput label="Signature" form="base64" value="0a1b2c3d" onChange={setValue} />
      <BytesInput
        label="Key material"
        form="hexadecimal"
        secret
        required
        value={undefined}
        onChange={setValue}
      />
      <BytesInput label="Not now" disabled value={value} onChange={setValue} />
    </Stack>
  );
}

export const gallery: GalleryEntry = {
  component: "BytesInput",
  about:
    "Bytes: a text to encrypt, a signature, a key. It is written as a text, in hexadecimal or in Base64, and it gives hexadecimal, as a ByteString of KMIP goes in the JSON.",
  samples: [
    { title: "A text, some bytes there were, a secret, and disabled", show: () => <Samples /> },
  ],
};
