import type { GalleryEntry } from "../gallery";
import { LanguageSwitch } from "./LanguageSwitch";

export const gallery: GalleryEntry = {
  component: "LanguageSwitch",
  about:
    "The language of the page. The profile has it whole and PlainPage as a flag: there is no other.",
  samples: [
    { title: "It changes the whole page", show: () => <LanguageSwitch /> },
    { title: "A flag alone", show: () => <LanguageSwitch compact /> },
  ],
};
