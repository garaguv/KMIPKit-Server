import type { GalleryEntry } from "../gallery";
import { Spinner } from "./Spinner";

export const gallery: GalleryEntry = {
  component: "Spinner",
  about:
    "Something is being done. A view of data that is coming has the skeleton of DataView instead.",
  samples: [{ title: "With what it waits for", show: () => <Spinner label="Checking the file" /> }],
};
