import type { GalleryEntry } from "../gallery";
import { JsonTree } from "./JsonTree";

const answer = {
  ObjectType: "SymmetricKey",
  UniqueIdentifier: "6f0c3a52-9d1e-4c7b-8a25",
  Attributes: {
    Name: ["payroll", "salaries"],
    GroupLink: [{ type: "NameReference", value: "payroll" }],
  },
  SymmetricKey: { KeyBlock: { KeyFormatType: "Raw", KeyValue: { KeyMaterial: "00" } } },
};

export const gallery: GalleryEntry = {
  component: "JsonTree",
  about:
    "What an operation of KMIP answers, with structures that have others inside, as the server gives it. What is known beforehand is a KeyValueList. A secret is said to be there, and is neither shown nor copied.",
  samples: [
    {
      title: "An answer of KMIP, with a secret inside of its key",
      show: () => <JsonTree label="The answer" value={answer} secrets={new Set(["KeyMaterial"])} />,
    },
    {
      title: "Any other JSON",
      show: () => (
        <JsonTree
          label="The labels"
          value={{ operation: "Get", at: [1, 2], of: [] }}
          secrets="none"
        />
      ),
    },
  ],
};
