import type { GalleryEntry } from "../gallery";
import { LanguageSwitch } from "./LanguageSwitch";

export const gallery: GalleryEntry = {
  component: "LanguageSwitch",
  about: "The language of the page. AppShell and PlainPage have it: there is no other.",
  samples: [{ title: "It changes the whole page", show: () => <LanguageSwitch /> }],
};
