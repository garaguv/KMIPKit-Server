import type { GalleryEntry } from "../gallery";
import { ThemeSwitch } from "./ThemeSwitch";

export const gallery: GalleryEntry = {
  component: "ThemeSwitch",
  about: "Light, dark, or what the system says. AppShell and PlainPage have it: there is no other.",
  samples: [{ title: "It changes the whole page", show: () => <ThemeSwitch /> }],
};
