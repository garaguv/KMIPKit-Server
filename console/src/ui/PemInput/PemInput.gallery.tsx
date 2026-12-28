import { useState } from "react";

import type { GalleryEntry } from "../gallery";
import { Stack } from "../Stack/Stack";
import { type Pem, PemInput } from "./PemInput";

const certificate: Pem = {
  kind: "CERTIFICATE",
  bytes: "308201",
  certificate: {
    sha256: "b2db06dc38aa0314f6b426c1ea79f7d2763985d231bfb84ed22a90a5977a6e1a",
    serialNumber: "4c019a77e2",
  },
};

function Samples() {
  const [empty, setEmpty] = useState<Pem>();
  const [read, setRead] = useState<Pem | undefined>(certificate);
  const [key, setKey] = useState<Pem | undefined>({ kind: "PRIVATE KEY", bytes: "3082" });
  return (
    <Stack gap="huge">
      <PemInput
        label="Certificate"
        hint="That of the client, and not that of who signed it."
        accept={["CERTIFICATE"]}
        required
        value={empty}
        onChange={setEmpty}
      />
      <PemInput label="One that was read" value={read} onChange={setRead} />
      <PemInput label="A key" value={key} onChange={setKey} />
    </Stack>
  );
}

export const gallery: GalleryEntry = {
  component: "PemInput",
  about:
    "A certificate or a key, from a file or from its text in PEM. The page reads it and says what it is: of a certificate, its SHA-256 and its serial number. It sends it nowhere: whoever uses it does.",
  samples: [{ title: "Empty, with a certificate, and with a key", show: () => <Samples /> }],
};
