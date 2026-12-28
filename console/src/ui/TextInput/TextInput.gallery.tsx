import { useState } from "react";

import type { GalleryEntry } from "../gallery";
import { Stack } from "../Stack/Stack";
import { TextInput } from "./TextInput";

function Samples() {
  const [value, setValue] = useState("7f1c7f0e-2f0e-4b53-9d1c-1d5a0c3e8a11");
  return (
    <Stack>
      <TextInput label="Name" value={value} onChange={setValue} />
      <TextInput
        label="Unique Identifier"
        hint="Whole: a part of it finds nothing."
        code
        value={value}
        onChange={setValue}
      />
      <TextInput label="Password" type="password" required value={value} onChange={setValue} />
      <TextInput label="Address" kind="address" value="127.0.0.1" onChange={setValue} />
      <TextInput
        label="Path in the disk"
        kind="whole-path"
        known={[{ value: "stdout", label: "The output of the server" }]}
        value="/run/server/status.sock"
        onChange={setValue}
      />
      <TextInput
        label="With a pattern and a measure"
        pattern="[a-z_]+"
        maxBytes={63}
        value="Public"
        onChange={setValue}
      />
      <TextInput label="Not now" disabled value={value} onChange={setValue} />
    </Stack>
  );
}

export const gallery: GalleryEntry = {
  component: "TextInput",
  about:
    "A line of text. With a `kind`, a `pattern` or a measure it says what is wrong as it is written. What has a few known values is a Select, and what is looked for is a SearchInput.",
  samples: [{ title: "Its kinds and its states", show: () => <Samples /> }],
};
