import type { GalleryEntry } from "../gallery";
import { NoWayBack } from "./NoWayBack";

export const gallery: GalleryEntry = {
  component: "NoWayBack",
  about:
    "Under the value of an attribute that ends or limits an object for ever. If it is grave, the dialog asks to type the name too.",
  samples: [
    { title: "A date that has come", show: () => <NoWayBack ways={["deactivates"]} /> },
    { title: "What is written once", show: () => <NoWayBack ways={["fixed"]} /> },
  ],
};
