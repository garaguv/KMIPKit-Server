import { useState } from "react";

import { DateTimeInput } from "../DateTimeInput/DateTimeInput";
import type { GalleryEntry } from "../gallery";
import { SearchInput } from "../SearchInput/SearchInput";
import { Select } from "../Select/Select";
import { Filters } from "./Filters";

const states = [
  { value: "", label: "Any" },
  { value: "Active", label: "Active" },
  { value: "Destroyed", label: "Destroyed" },
] as const;
type State = (typeof states)[number]["value"];
const none = { client: "", state: "" as State, from: undefined as string | undefined };

function Asked() {
  const [written, setWritten] = useState(none);
  const [asked, setAsked] = useState({ ...none, state: "Active" as State });
  const without = (some: Partial<typeof none>) => () => {
    setWritten({ ...asked, ...some });
    setAsked({ ...asked, ...some });
  };
  return (
    <Filters
      applied={[
        { label: "Client", value: asked.client, onRemove: without({ client: "" }) },
        { label: "State", value: asked.state, onRemove: without({ state: "" }) },
        { label: "Since", value: asked.from ?? "", onRemove: without({ from: undefined }) },
      ].filter(({ value }) => value !== "")}
      more={{
        inUse: asked.from === undefined ? 0 : 1,
        controls: (
          <DateTimeInput
            label="Since"
            value={written.from}
            onChange={(from) => {
              setWritten({ ...written, from });
            }}
          />
        ),
      }}
      onSubmit={() => {
        setAsked(written);
      }}
      onClear={() => {
        setWritten(none);
        setAsked(none);
      }}
    >
      <SearchInput
        label="Client"
        value={written.client}
        onChange={(client) => {
          setWritten({ ...written, client });
        }}
      />
      <Select
        label="State"
        options={states}
        value={written.state}
        onChange={(state) => {
          setWritten({ ...written, state });
        }}
      />
    </Filters>
  );
}

function AtOnce() {
  const [text, setText] = useState("");
  const clear = () => {
    setText("");
  };
  return (
    <Filters
      applied={text === "" ? [] : [{ label: "Name", value: text, onRemove: clear }]}
      onClear={clear}
    >
      <SearchInput label="Name" value={text} onChange={setText} />
    </Filters>
  );
}

export const gallery: GalleryEntry = {
  component: "Filters",
  about:
    "The filters of a list, in a row, and what is filtered, to take it away. Three or four are always seen, and the rest are in `more`. With `onSubmit` the server is asked when it is pressed, because each time leaves a line in the audit trail; without it they count as they are changed.",
  samples: [
    { title: "The server looks", show: () => <Asked /> },
    { title: "The page looks", show: () => <AtOnce /> },
  ],
};
