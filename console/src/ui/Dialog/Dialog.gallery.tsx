import { useState } from "react";

import { Button } from "../Button/Button";
import type { GalleryEntry } from "../gallery";
import { Text } from "../Text/Text";
import { Dialog } from "./Dialog";

function Sample() {
  const [open, setOpen] = useState(false);
  const close = () => {
    setOpen(false);
  };
  return (
    <>
      <Button
        label="Open it"
        onPress={() => {
          setOpen(true);
        }}
      />
      <Dialog
        open={open}
        onClose={close}
        title="What the server says of itself"
        actions={<Button label="Done" tone="accent" onPress={close} />}
      >
        <Text>
          The keyboard stays inside, Escape closes it, and the focus goes back to the button.
        </Text>
      </Dialog>
    </>
  );
}

export const gallery: GalleryEntry = {
  component: "Dialog",
  about:
    "Something to finish or to leave before going on with the page. To confirm an action it is always ConfirmDialog.",
  samples: [{ title: "With a button that opens it", show: () => <Sample /> }],
};
