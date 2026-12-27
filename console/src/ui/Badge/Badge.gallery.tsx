import type { GalleryEntry } from "../gallery";
import { Inline } from "../Inline/Inline";
import { Badge } from "./Badge";

export const gallery: GalleryEntry = {
  component: "Badge",
  about: "A word that says what kind of thing something is. How something is, is a StatusBadge.",
  samples: [
    {
      title: "Its tones",
      show: () => (
        <Inline>
          <Badge label="AES" />
          <Badge label="this node" tone="accent" />
        </Inline>
      ),
    },
  ],
};
