import { useState } from "react";

import { Alert } from "../Alert/Alert";
import { Button } from "../Button/Button";
import type { GalleryEntry } from "../gallery";
import { Stack } from "../Stack/Stack";
import { Arrival } from "./Arrival";

function Asked() {
  const [times, setTimes] = useState(0);
  return (
    <Stack>
      <Button
        label="Make the key"
        onPress={() => {
          setTimes(times + 1);
        }}
      />
      {times > 0 && (
        <Arrival key={times} label="The key is made">
          <Alert tone="success" title="The key is made" />
        </Arrival>
      )}
    </Stack>
  );
}

export const gallery: GalleryEntry = {
  component: "Arrival",
  about:
    "Around what comes under a form because it was sent: it is brought into view and takes the focus. Not for what comes by itself, such as the data of a page.",
  samples: [{ title: "It comes when the button is pressed", show: () => <Asked /> }],
};
