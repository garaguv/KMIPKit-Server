import { useState } from "react";

import type { GalleryEntry } from "../gallery";
import { Stack } from "../Stack/Stack";
import { SearchInput } from "./SearchInput";

function Samples() {
  const [value, setValue] = useState("limits");
  return (
    <Stack>
      <SearchInput label="Setting" value={value} onChange={setValue} />
      <SearchInput label="Setting" labelHidden value="" onChange={setValue} />
      <SearchInput label="Not now" disabled value={value} onChange={setValue} />
    </Stack>
  );
}

export const gallery: GalleryEntry = {
  component: "SearchInput",
  about:
    "What to look for, with a button that empties it. When the server is the one that looks, it goes in Filters.",
  samples: [{ title: "With something, empty and disabled", show: () => <Samples /> }],
};
