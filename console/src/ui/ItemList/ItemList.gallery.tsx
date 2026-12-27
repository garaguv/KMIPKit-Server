import { useState } from "react";

import { FingerprintInput } from "../FingerprintInput/FingerprintInput";
import type { GalleryEntry } from "../gallery";
import { Select } from "../Select/Select";
import { TextInput } from "../TextInput/TextInput";
import { ItemList } from "./ItemList";

const suites = ["TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256", "TLS_AES_128_GCM_SHA256"];

function Texts() {
  const [value, setValue] = useState(["key-1", "key-2"]);
  return (
    <ItemList
      label="Keys"
      hint="By what the backend calls each."
      addLabel="Add a key"
      blank={() => ""}
      value={value}
      onChange={setValue}
    >
      {(item) => <TextInput {...item} code required />}
    </ItemList>
  );
}

function Ordered() {
  const [value, setValue] = useState(suites.slice(0, 2));
  const left = suites.filter((it) => !value.includes(it));
  return (
    <ItemList
      label="Cipher suites"
      hint="The preferred first."
      ordered
      addLabel="Add a suite"
      choices={left.map((it) => ({ value: it, label: it }))}
      blank={(choice) => choice}
      value={value}
      onChange={setValue}
    >
      {({ value: suite, ...item }) => (
        <Select
          {...item}
          value={suite}
          options={[suite, ...left].map((it) => ({ value: it, label: it }))}
        />
      )}
    </ItemList>
  );
}

function Named() {
  const [value, setValue] = useState([{ tag: "Comment", text: "Of the payments" }]);
  return (
    <ItemList
      label="Attributes"
      addLabel="Add an attribute"
      choices={["Comment", "ContactInformation"].map((it) => ({ value: it, label: it }))}
      blank={(tag) => ({ tag, text: "" })}
      title={({ tag }) => tag}
      value={value}
      onChange={setValue}
    >
      {({ value: attribute, onChange, ...item }) => (
        <TextInput
          {...item}
          value={attribute.text}
          onChange={(text) => {
            onChange({ ...attribute, text });
          }}
        />
      )}
    </ItemList>
  );
}

function None() {
  const [value, setValue] = useState<string[]>([]);
  return (
    <ItemList
      label="Libraries"
      addLabel="Add a library"
      blank={() => ""}
      value={value}
      onChange={setValue}
    >
      {(item) => <FingerprintInput {...item} required />}
    </ItemList>
  );
}

export const gallery: GalleryEntry = {
  component: "ItemList",
  about:
    "A list where each item is one control, whatever it is: texts, numbers, dates, SHA-256. When each is several it is a BlockList, and some of many known ones are a CheckboxGroup.",
  samples: [
    { title: "Texts", show: () => <Texts /> },
    { title: "Some of those that are known, in an order that counts", show: () => <Ordered /> },
    { title: "Each with its name, chosen when it is added", show: () => <Named /> },
    { title: "Empty", show: () => <None /> },
  ],
};
