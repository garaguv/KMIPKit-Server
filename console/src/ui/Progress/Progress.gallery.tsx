import type { GalleryEntry } from "../gallery";
import { Progress } from "./Progress";

export const gallery: GalleryEntry = {
  component: "Progress",
  about:
    "Something that takes long: the check of the audit chain, a comparison, an adoption. The status says when it ended, and only then its own call is asked again.",
  samples: [
    {
      title: "The server says how far it is",
      show: () => (
        <Progress
          label="Checking the chain"
          value={12000}
          max={48213}
          hint="12,000 of 48,213 lines"
        />
      ),
    },
    {
      title: "It does not",
      show: () => <Progress label="Comparing" hint="3 differences so far" />,
    },
  ],
};
