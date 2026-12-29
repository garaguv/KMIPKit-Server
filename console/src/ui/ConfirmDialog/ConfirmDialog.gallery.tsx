import { useState } from "react";

import { Button } from "../Button/Button";
import type { GalleryEntry } from "../gallery";
import { Text } from "../Text/Text";
import { ConfirmDialog } from "./ConfirmDialog";

const wait = () => new Promise<void>((done) => setTimeout(done, 1000));

function Plain() {
  const [open, setOpen] = useState(false);
  return (
    <>
      <Button
        label="Compare now"
        onPress={() => {
          setOpen(true);
        }}
      />
      <ConfirmDialog
        open={open}
        onClose={() => {
          setOpen(false);
        }}
        title="Compare the catalogue and the backend now?"
        confirmLabel="Compare"
        onConfirm={wait}
      >
        <Text>The backend is asked for every key. It may take some minutes.</Text>
      </ConfirmDialog>
    </>
  );
}

function Lasting() {
  const [open, setOpen] = useState(false);
  return (
    <>
      <Button
        label="Adopt these keys"
        tone="accent"
        onPress={() => {
          setOpen(true);
        }}
      />
      <ConfirmDialog
        open={open}
        onClose={() => {
          setOpen(false);
        }}
        title="Adopt these keys for app?"
        tone="accent"
        name="app"
        confirmLabel="Adopt these keys"
        onConfirm={wait}
      >
        <Text>They will be objects of app. Nothing here undoes it.</Text>
      </ConfirmDialog>
    </>
  );
}

function Dangerous({ failure }: { failure?: string }) {
  const [open, setOpen] = useState(false);
  return (
    <>
      <Button
        label="Destroy"
        tone="danger"
        onPress={() => {
          setOpen(true);
        }}
      />
      <ConfirmDialog
        open={open}
        onClose={() => {
          setOpen(false);
        }}
        title="Destroy this key?"
        tone="danger"
        name="payments-2026"
        confirmLabel="Destroy"
        onConfirm={async () => {
          await wait();
          if (failure !== undefined) throw new Error(failure);
        }}
      >
        <Text>What was encrypted with it is lost. It cannot be undone.</Text>
      </ConfirmDialog>
    </>
  );
}

export const gallery: GalleryEntry = {
  component: "ConfirmDialog",
  about:
    "The one way of asking before something is done. With the tone `danger`, for what destroys or opens something, the name of the thing has to be typed. What destroys nothing, and nobody can undo, may ask for a name without being red.",
  samples: [
    { title: "Something that can be undone", show: () => <Plain /> },
    { title: "Something that lasts, and destroys nothing", show: () => <Lasting /> },
    { title: "Something that destroys", show: () => <Dangerous /> },
    { title: "The server refuses it", show: () => <Dangerous failure="The key is Active." /> },
  ],
};
