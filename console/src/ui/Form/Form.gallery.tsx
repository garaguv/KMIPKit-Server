import { useState } from "react";

import { Button } from "../Button/Button";
import type { GalleryEntry } from "../gallery";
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

export const gallery: GalleryEntry = {
  component: "Form",
  about:
    "Controls that are sent together, with its button or with Enter. The button is busy while it is being sent, and what the server says when it refuses is under the form.",
  samples: [
    { title: "It takes a second and a half", show: () => <Sample /> },
    { title: "It fails", show: () => <Sample failure="There is a client with that name." /> },
  ],
};
