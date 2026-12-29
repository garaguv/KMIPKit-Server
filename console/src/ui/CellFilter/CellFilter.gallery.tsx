import { useState } from "react";

import type { GalleryEntry } from "../gallery";
import { Stack } from "../Stack/Stack";
import { Text } from "../Text/Text";
import { CellFilter } from "./CellFilter";

function Pressed() {
  const [said, setSaid] = useState("Nothing yet");
  return (
    <Stack gap="small">
      <CellFilter
        what="Owner: app"
        onFilter={(isIt) => {
          setSaid(isIt ? "Only those of app" : "All but those of app");
        }}
      >
        <Text>app</Text>
      </CellFilter>
      <Text muted>{said}</Text>
    </Stack>
  );
}

export const gallery: GalleryEntry = {
  component: "CellFilter",
  about:
    "The value of a cell of a list that the server filters, with the mouse over it or the focus in it. It is not for the first cell of a row, which is a link whole.",
  samples: [{ title: "A cell", show: () => <Pressed /> }],
};
