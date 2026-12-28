import type { GalleryEntry } from "../gallery";
import { Inline } from "../Inline/Inline";
import { StatusBadge } from "./StatusBadge";

export const gallery: GalleryEntry = {
  component: "StatusBadge",
  about:
    "How something is. The word says it, and the icon and the colour help to find it in a table.",
  samples: [
    {
      title: "Every state",
      show: () => (
        <Inline>
          <StatusBadge tone="neutral" label="Pre-Active" />
          <StatusBadge tone="success" label="Active" />
          <StatusBadge tone="info" label="Restoring" />
          <StatusBadge tone="warning" label="Expires soon" />
          <StatusBadge tone="danger" label="Compromised" />
        </Inline>
      ),
    },
  ],
};
