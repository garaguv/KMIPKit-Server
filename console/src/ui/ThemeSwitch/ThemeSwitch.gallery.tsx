import type { GalleryEntry } from "../gallery";
import { ThemeSwitch } from "./ThemeSwitch";

export const gallery: GalleryEntry = {
  component: "ThemeSwitch",
  about:
    "Light, dark, or what the system says. The profile has it whole and PlainPage as a button: there is no other.",
  samples: [
    { title: "It changes the whole page", show: () => <ThemeSwitch /> },
    { title: "A button alone", show: () => <ThemeSwitch compact /> },
  ],
};
