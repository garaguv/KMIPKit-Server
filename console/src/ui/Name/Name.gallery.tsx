import type { GalleryEntry } from "../gallery";
import { Name } from "./Name";

export const gallery: GalleryEntry = {
  component: "Name",
  about:
    "A name, or any text, that somebody from outside wrote. An object is an ObjectName, which has it inside; what is copied letter by letter is an Identifier.",
  samples: [
    { title: "As most of them are", show: () => <Name>payroll 2026</Name> },
    {
      title: "With a mark of direction and a space at its end, which are written",
      show: () => <Name>{"abc\u202Egnp.exe "}</Name>,
    },
    { title: "A long one, cut in a list", show: () => <Name>{"payroll ".repeat(30)}</Name> },
    { title: "The same on its page", show: () => <Name whole>{"payroll ".repeat(30)}</Name> },
  ],
};
