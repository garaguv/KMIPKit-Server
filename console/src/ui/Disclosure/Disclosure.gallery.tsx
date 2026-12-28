import { useState } from "react";

import type { Sentence } from "#lib/sentence";

import { Form } from "../Form/Form";
import type { GalleryEntry } from "../gallery";
import { NumberInput } from "../NumberInput/NumberInput";
import { Stack } from "../Stack/Stack";
import { Text } from "../Text/Text";
import { Disclosure } from "./Disclosure";

const nothing = () => undefined;
const errors = [
  { path: "limits.max_depth", why: "must be a whole number from 1 to 128" as Sentence },
];

function Last() {
  const [last, setLast] = useState("none");
  return (
    <Stack>
      <Text>The last one that was opened: {last}</Text>
      {["Limits", "Search"].map((title) => (
        <Disclosure
          key={title}
          title={title}
          onOpen={() => {
            setLast(title);
          }}
        >
          <Text>What it has.</Text>
        </Disclosure>
      ))}
    </Stack>
  );
}

export const gallery: GalleryEntry = {
  component: "Disclosure",
  about:
    "A part that opens and closes, for what is not always looked at: the settings that few change. What everybody has to see is a Section.",
  samples: [
    {
      title: "Closed, with a line of what it is, and open",
      show: () => (
        <Stack>
          <Disclosure title="Limits" description="How much a client may take.">
            <Text>What it has.</Text>
          </Disclosure>
          <Disclosure title="Search" open>
            <Text>What it has.</Text>
          </Disclosure>
        </Stack>
      ),
    },
    { title: "It says when it is opened, for a screen to keep it", show: () => <Last /> },
    {
      title: "In a form, with something wrong inside: its head says it",
      show: () => (
        <Form submitLabel="Save" onSubmit={nothing} errors={errors}>
          <Disclosure title="Limits" path="limits">
            <NumberInput
              label="Deepest nesting"
              path="limits.max_depth"
              value={500}
              onChange={nothing}
            />
          </Disclosure>
        </Form>
      ),
    },
  ],
};
