import { useState } from "react";

import { Button } from "../Button/Button";
import type { GalleryEntry } from "../gallery";
import { GoTo } from "../GoTo/GoTo";
import { Identifier } from "../Identifier/Identifier";
import { Stack } from "../Stack/Stack";
import { StatusBadge } from "../StatusBadge/StatusBadge";
import { KeyValueList } from "./KeyValueList";

function Places() {
  const [times, setTimes] = useState(0);
  return (
    <Stack>
      <Button
        label="Go to the second"
        onPress={() => {
          setTimes(times + 1);
        }}
      />
      <KeyValueList
        items={[
          { label: "max_connections", path: "row.max_connections", value: "256" },
          { label: "max_depth", path: "row.max_depth", value: "32" },
        ]}
      />
      {times > 0 && <GoTo key={times} path="row.max_depth" />}
    </Stack>
  );
}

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
    {
      title: "Beside something: each value under its label",
      show: () => (
        <KeyValueList
          aside
          items={[
            { label: "Type", value: "SymmetricKey" },
            { label: "Algorithm", value: "AES" },
            {
              label: "Unique Identifier",
              value: <Identifier>7f1c7f0e-2f0e-4b53-9d1c-1d5a0c3e8a11</Identifier>,
            },
          ]}
        />
      ),
    },
    { title: "Each in a place that a search or an address goes to", show: () => <Places /> },
  ],
};
