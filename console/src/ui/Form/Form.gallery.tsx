import { useState } from "react";

import type { Sentence } from "#lib/sentence";

import { Button } from "../Button/Button";
import type { GalleryEntry } from "../gallery";
import { Text } from "../Text/Text";
import { TextInput } from "../TextInput/TextInput";
import { Form } from "./Form";

function Sample({ failure }: { failure?: string }) {
  const [name, setName] = useState("");
  return (
    <Form
      submitLabel="Save"
      actions={
        <Button
          label="Empty it"
          onPress={() => {
            setName("");
          }}
        />
      }
      onSubmit={async () => {
        await new Promise((done) => setTimeout(done, 1500));
        if (failure !== undefined) throw new Error(failure);
      }}
    >
      <TextInput label="Name" required value={name} onChange={setName} />
    </Form>
  );
}

/** As a call that fails says it. */
const refused = Object.assign(new Error("the configuration is not valid"), {
  problem: {
    errors: [
      { path: "clients[1].name", why: "is missing" as Sentence },
      { path: null, why: "there is no client that may do this" as Sentence },
    ],
  },
});

function Refused() {
  const [name, setName] = useState("");
  return (
    <Form
      submitLabel="Save"
      warnings={[
        { path: "clients[1].name", why: "is the name of a client that was removed" as Sentence },
      ]}
      onSubmit={() => Promise.reject(refused)}
    >
      <TextInput label="Name" path="clients[1].name" value={name} onChange={setName} />
    </Form>
  );
}

const places = Array.from({ length: 30 }, (_, at) => `Name of the client ${at + 1}`);

function Long() {
  const [names, setNames] = useState<Readonly<Record<string, string>>>({});
  return (
    <Form
      long
      idle={Object.values(names).every((name) => name === "")}
      actions={
        Object.values(names).every((name) => name === "") && <Text muted>Nothing is written.</Text>
      }
      submitLabel="Save"
      onSubmit={() => Promise.reject(new Error("There is a client with that name."))}
    >
      {places.map((place) => (
        <TextInput
          key={place}
          label={place}
          value={names[place] ?? ""}
          onChange={(name) => {
            setNames({ ...names, [place]: name });
          }}
        />
      ))}
    </Form>
  );
}

export const gallery: GalleryEntry = {
  component: "Form",
  about:
    "Controls that are sent together, with its button or with Enter. The button is busy while it is being sent, and what the server says when it refuses is under the form. What it says of one place is at the control that has that `path`, and at the top. With `changed`, it is asked before going to another page. With `long`, its buttons go first.",
  samples: [
    { title: "It takes a second and a half", show: () => <Sample /> },
    { title: "It fails", show: () => <Sample failure="There is a client with that name." /> },
    { title: "It fails, and the server says where", show: () => <Refused /> },
    {
      title: "Long: with something written it has its button, which stays in sight, and it fails",
      show: () => <Long />,
    },
  ],
};
