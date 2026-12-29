import { useState } from "react";

import { FingerprintInput } from "../FingerprintInput/FingerprintInput";
import type { GalleryEntry } from "../gallery";
import { KeyMark } from "../KeyMark/KeyMark";
import { Stack } from "../Stack/Stack";
import { TextInput } from "../TextInput/TextInput";
import { RadioGroup } from "./RadioGroup";

const options = [
  { value: "look", label: "To look", hint: "It sees everything, and changes nothing." },
  { value: "change", label: "To change", hint: "It changes the configuration too." },
] as const;

function Samples() {
  const [value, setValue] = useState<"look" | "change">();
  return (
    <Stack>
      <RadioGroup
        label="The console"
        required
        options={options}
        value={value}
        onChange={setValue}
      />
      <RadioGroup label="Not now" disabled options={options} value="look" onChange={setValue} />
    </Stack>
  );
}

function WithFields() {
  const [value, setValue] = useState<"sha256" | "serial">("sha256");
  const [text, setText] = useState("");
  return (
    <RadioGroup
      label="The certificate"
      hint="By what it is known."
      options={[
        {
          value: "sha256",
          label: "By its SHA-256",
          hint: "That one and no other.",
          children: <FingerprintInput label="SHA-256" value={text} onChange={setText} />,
        },
        {
          value: "serial",
          label: "By its serial number",
          hint: "The one with that number that an authority signed.",
          children: <TextInput label="Serial number" code value={text} onChange={setText} />,
        },
      ]}
      value={value}
      onChange={setValue}
    />
  );
}

const keys = [
  { id: "6f0c3a52-9d1e-4c7b-8a25-0be3f1d4c960", label: "payroll 2026", state: "Active" },
  { id: "e07a5b19-c28d-4d36-a6f1-83c05e9b7d24", label: "payroll 2027", state: "PreActive" },
];

function Keys() {
  const [value, setValue] = useState<string>();
  return (
    <RadioGroup
      label="The key"
      required
      options={keys.map(({ id, label, state }) => ({
        value: id,
        label,
        mark: <KeyMark identifier={id} state={state} />,
        hint: `AES · ${state}`,
      }))}
      value={value}
      onChange={setValue}
    />
  );
}

export const gallery: GalleryEntry = {
  component: "RadioGroup",
  about:
    "One of a few, when each has to be explained, or has fields of its own: only those of the chosen one are there. The rest is a Select.",
  samples: [
    { title: "With an explanation, and disabled", show: () => <Samples /> },
    { title: "Each with its fields", show: () => <WithFields /> },
    { title: "Of objects, each with its mark", show: () => <Keys /> },
  ],
};
