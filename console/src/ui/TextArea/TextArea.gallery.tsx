import { useState } from "react";

import type { GalleryEntry } from "../gallery";
import { Stack } from "../Stack/Stack";
import { TextArea } from "./TextArea";

function Samples() {
  const [value, setValue] = useState("What a key encrypts.");
  const [json, setJson] = useState('{ "tag": "RequestMessage" }');
  return (
    <Stack>
      <TextArea label="Text" hint="It goes in one request." value={value} onChange={setValue} />
      <TextArea label="Message" json lines={8} value={json} onChange={setJson} />
      <TextArea label="A message with something wrong" json value="{ tag: }" onChange={setJson} />
      <TextArea label="Not now" disabled value={value} onChange={setValue} />
    </Stack>
  );
}

export const gallery: GalleryEntry = {
  component: "TextArea",
  about:
    "A text of several lines. With `json`, an object in JSON. What becomes bytes is a BytesInput, and a certificate or a key a PemInput.",
  samples: [{ title: "Its kinds and its states", show: () => <Samples /> }],
};
