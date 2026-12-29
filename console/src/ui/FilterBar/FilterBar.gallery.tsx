import { useState } from "react";

import type { FilterField } from "#lib/filters";

import type { GalleryEntry } from "../gallery";
import { FilterBar, type Filtered } from "./FilterBar";

export const fields: FilterField[] = [
  {
    field: "name",
    word: "name",
    label: "Name",
    kind: "text",
    ops: ["contains", "does_not_contain", "is", "is_not", "exists", "does_not_exist"],
  },
  {
    field: "state",
    word: "state",
    label: "State",
    kind: "choice",
    ops: ["is", "is_not"],
    choices: [
      { value: "PreActive", label: "Pre-Active", hint: "It is not in use yet." },
      { value: "Active", label: "Active", hint: "It is in use." },
      { value: "Destroyed", label: "Destroyed", hint: "Its key is erased." },
    ],
  },
  {
    field: "length",
    word: "length",
    label: "Length",
    kind: "number",
    ops: ["is", "is_not", "less", "at_least"],
  },
  { field: "made", word: "made", label: "Made", kind: "date", ops: ["after", "before"] },
];

function Asked({ value }: { value: Filtered }) {
  const [filtered, setFiltered] = useState(value);
  return (
    <FilterBar
      fields={fields}
      text={{ field: "text", label: "a name" }}
      value={filtered}
      onChange={setFiltered}
    />
  );
}

export const gallery: GalleryEntry = {
  component: "FilterBar",
  about:
    "Over a list that the server filters by several things and by parts of them: a bar to write in, and the filters that were chosen. What it gives goes in the address, and `filtersOf` says what to ask for. With few things to filter by, Filters.",
  samples: [
    { title: "With nothing", show: () => <Asked value={{ query: "", filters: [] }} /> },
    {
      title: "Written, chosen, and one with no effect",
      show: () => (
        <Asked
          value={{
            query: "not name: pay",
            filters: [
              { field: "state", op: "is", values: ["PreActive", "Active"] },
              { field: "length", op: "less", values: ["256"], off: true },
            ],
          }}
        />
      ),
    },
    {
      title: "What cannot be read",
      show: () => <Asked value={{ query: "state: Asleep", filters: [] }} />,
    },
  ],
};
