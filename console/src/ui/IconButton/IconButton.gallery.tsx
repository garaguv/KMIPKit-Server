import type { GalleryEntry } from "../gallery";
import { Inline } from "../Inline/Inline";
import { IconButton } from "./IconButton";

const nothing = () => undefined;

export const gallery: GalleryEntry = {
  component: "IconButton",
  about:
    "A button with no text, for an icon everybody knows. If there is room, a Button says more.",
  samples: [
    {
      title: "Its sizes, and disabled",
      show: () => (
        <Inline>
          <IconButton icon="copy" label="Copy the identifier" onPress={nothing} />
          <IconButton icon="copy" label="Copy the identifier" size="small" onPress={nothing} />
          <IconButton icon="copy" label="Copy the identifier" disabled onPress={nothing} />
        </Inline>
      ),
    },
  ],
};
