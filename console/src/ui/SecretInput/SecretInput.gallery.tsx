import { useState } from "react";

import type { GalleryEntry } from "../gallery";
import { Stack } from "../Stack/Stack";
import { type FreeBlock, SecretInput, type SecretValue } from "./SecretInput";

const set = (from: string): SecretValue => ({ secret: "set", from });

function Samples() {
  const [kept, setKept] = useState<SecretValue | string>(set("clients[2].users[0].password_hash"));
  const [hash, setHash] = useState<SecretValue | string>();
  const [block, setBlock] = useState<SecretValue | FreeBlock>(set("plugin.settings"));
  const [written, setWritten] = useState<SecretValue | FreeBlock>();
  return (
    <Stack gap="huge">
      <SecretInput
        label="Password that is set"
        format="password_hash"
        value={kept}
        onChange={setKept}
      />
      <SecretInput
        label="Password of a new user"
        format="password_hash"
        required
        value={hash}
        onChange={setHash}
      />
      <SecretInput
        label="A new one, not saved yet"
        format="password_hash"
        value="$pbkdf2-sha256$i=600000$AAAA$AAAA"
        onChange={setHash}
      />
      <SecretInput label="Settings of the plugin" format="free" value={block} onChange={setBlock} />
      <SecretInput
        label="Settings that nobody wrote"
        format="free"
        value={written}
        onChange={setWritten}
      />
    </Stack>
  );
}

export const gallery: GalleryEntry = {
  component: "SecretInput",
  about:
    "A secret of the configuration: that it is set and where, to keep it as it is or to give another. Of a password only the hash is given, made in the browser. What is written is not here once it is taken. The password of who signs in is a TextInput.",
  samples: [
    { title: "Set, new, taken, and a block that nobody describes", show: () => <Samples /> },
  ],
};
