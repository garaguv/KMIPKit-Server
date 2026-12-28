import { useState } from "react";

import type { Sentence } from "#lib/sentence";

import { CheckboxGroup } from "../CheckboxGroup/CheckboxGroup";
import { Form } from "../Form/Form";
import type { GalleryEntry } from "../gallery";
import { TextInput } from "../TextInput/TextInput";
import { BlockList } from "./BlockList";

const operations = ["Create", "Destroy", "Get", "Locate"].map((it) => ({ value: it, label: it }));
const errors = [
  { path: "clients[1].name", why: "is missing" as Sentence },
  { path: "clients[1].operations[0]", why: "is not an operation of this server" as Sentence },
];

function Clients({ wrong = false }: { wrong?: boolean }) {
  const [value, setValue] = useState([
    { name: "backup", operations: ["Get"] },
    { name: "", operations: ["Create"] },
  ]);
  return (
    <Form submitLabel="Save" onSubmit={() => undefined} errors={wrong ? errors : []}>
      <BlockList
        label="Clients"
        hint="Who gets in, and what each may do."
        path="clients"
        value={value}
        onChange={setValue}
        title={({ name }) => name}
        description={(client) => client.operations.join(", ")}
        addLabel="Add a client"
        blank={() => ({ name: "", operations: [] })}
        removeLabel="Remove the client"
        removed="Its certificate gets nothing once it is saved. Its keys stay."
      >
        {({ value: client, onChange, path = "" }) => (
          <>
            <TextInput
              label="Name"
              required
              path={`${path}.name`}
              value={client.name}
              onChange={(name) => {
                onChange({ ...client, name });
              }}
            />
            <CheckboxGroup
              label="Operations"
              path={`${path}.operations`}
              options={operations}
              value={client.operations}
              onChange={(chosen) => {
                onChange({ ...client, operations: chosen });
              }}
            />
          </>
        )}
      </BlockList>
    </Form>
  );
}

export const gallery: GalleryEntry = {
  component: "BlockList",
  about:
    "A list where each item is several controls: the clients of the configuration. Each opens and closes, and to take one out is asked first. It goes in a Form. When each item is one control it is an ItemList.",
  samples: [
    { title: "Two, and one has no name yet", show: () => <Clients /> },
    { title: "With what the server found wrong", show: () => <Clients wrong /> },
  ],
};
