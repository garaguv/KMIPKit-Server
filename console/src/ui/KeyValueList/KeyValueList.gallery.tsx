import type { GalleryEntry } from "../gallery";
import { Identifier } from "../Identifier/Identifier";
import { StatusBadge } from "../StatusBadge/StatusBadge";
import { KeyValueList } from "./KeyValueList";

export const gallery: GalleryEntry = {
  component: "KeyValueList",
  about: "One thing, and its values with their names. Several things of the same kind are a Table.",
  samples: [
    {
      title: "Values of several kinds",
      show: () => (
        <KeyValueList
          items={[
            {
              label: "Unique Identifier",
              value: <Identifier>7f1c7f0e-2f0e-4b53-9d1c-1d5a0c3e8a11</Identifier>,
            },
            { label: "State", value: <StatusBadge kind="state" name="Active" /> },
            { label: "Length", value: "256 bits" },
            { label: "What there is none of", value: null },
          ]}
        />
      ),
    },
  ],
};
