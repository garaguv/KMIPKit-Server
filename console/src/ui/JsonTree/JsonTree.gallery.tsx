import type { GalleryEntry } from "../gallery";
import { JsonTree } from "./JsonTree";

const answer = {
  tag: "ResponseMessage",
  value: [
    {
      tag: "BatchItem",
      value: [
        { tag: "Operation", type: "Enumeration", value: "Get" },
        { tag: "ResultStatus", type: "Enumeration", value: "Success" },
        {
          tag: "ResponsePayload",
          value: [
            { tag: "UniqueIdentifier", type: "Identifier", value: "6f0c3a52-9d1e-4c7b-8a25" },
            {
              tag: "SymmetricKey",
              value: [
                {
                  tag: "KeyBlock",
                  value: [
                    { tag: "KeyFormatType", type: "Enumeration", value: "Raw" },
                    { tag: "KeyMaterial", type: "ByteString", value: "00" },
                  ],
                },
              ],
            },
          ],
        },
      ],
    },
  ],
};

export const gallery: GalleryEntry = {
  component: "JsonTree",
  about:
    "A message of KMIP, or attributes that have others inside, as the server gives them. What is known beforehand is a KeyValueList. A secret is said to be there, and is neither shown nor copied.",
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
