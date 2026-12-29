import type { GalleryEntry } from "../gallery";
import { NotYet } from "./NotYet";

export const gallery: GalleryEntry = {
  component: "NotYet",
  about:
    "What the contract has and this server does not do yet, by `useDoes`. DataView and ErrorState put it by themselves when a call says so.",
  samples: [{ title: "All there is", show: () => <NotYet /> }],
};
