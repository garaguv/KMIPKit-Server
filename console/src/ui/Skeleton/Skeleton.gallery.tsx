import type { GalleryEntry } from "../gallery";
import { Skeleton } from "./Skeleton";

export const gallery: GalleryEntry = {
  component: "Skeleton",
  about: "The place of what is coming. DataView puts it: a screen does not use it by itself.",
  samples: [
    { title: "Lines of text", show: () => <Skeleton shape="text" /> },
    { title: "The rows of a table", show: () => <Skeleton shape="table" /> },
    { title: "The cards of a grid", show: () => <Skeleton shape="cards" /> },
  ],
};
