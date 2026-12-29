import type { GalleryEntry } from "../gallery";
import { NotTaken } from "./NotTaken";

export const gallery: GalleryEntry = {
  component: "NotTaken",
  about:
    "Under the title of a screen whose address says something: a filter, a part, a version. What the page itself cannot take of it is said, and not passed over.",
  samples: [
    {
      title: "An address with nothing wrong has nothing to say",
      show: () => <NotTaken takes={{ state: ["Active"] }} />,
    },
  ],
};
