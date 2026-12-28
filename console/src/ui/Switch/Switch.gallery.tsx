import { useState } from "react";

import type { Sentence } from "#lib/sentence";

import { Form } from "../Form/Form";
import type { GalleryEntry } from "../gallery";
import { Stack } from "../Stack/Stack";
import { TextInput } from "../TextInput/TextInput";
import { Switch } from "./Switch";

function Samples() {
  const [checked, setChecked] = useState(true);
  return (
    <Stack gap="medium">
      <Switch label="Only what differs" checked={checked} onChange={setChecked} />
      <Switch
        label="The default values too"
        hint="The settings nobody wrote."
        checked={!checked}
        onChange={(value) => {
          setChecked(!value);
        }}
      />
      <Switch label="Not now" disabled checked={checked} onChange={setChecked} />
    </Stack>
  );
}

const errors = [{ path: "https.address", why: "is taken by another program" as Sentence }];

function WithFields() {
  const [checked, setChecked] = useState(true);
  const [address, setAddress] = useState("0.0.0.0:8443");
  return (
    <Switch
      label="KMIP over HTTPS"
      hint="A second door, on an address of its own."
      path="https"
      checked={checked}
      onChange={setChecked}
    >
      <TextInput
        label="Address"
        kind="address"
        required
        path="https.address"
        value={address}
        onChange={setAddress}
      />
    </Switch>
  );
}

export const gallery: GalleryEntry = {
  component: "Switch",
  about:
    "On or off, that counts at once. It may have fields of its own, which are there while it is on: a block of the configuration that turns something on by being written. What waits for its form to be sent is a Checkbox.",
  samples: [
    { title: "Its states", show: () => <Samples /> },
    { title: "With fields of its own", show: () => <WithFields /> },
    {
      title: "The server found something wrong in one of them, and it is said there",
      show: () => (
        <Form submitLabel="Save" onSubmit={() => undefined} errors={errors}>
          <WithFields />
        </Form>
      ),
    },
  ],
};
