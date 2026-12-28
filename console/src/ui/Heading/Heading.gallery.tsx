import type { GalleryEntry } from "../gallery";
import { Heading } from "./Heading";

export const gallery: GalleryEntry = {
  component: "Heading",
  about:
    "The title of a part of the page. Seldom used by itself: PageHeader, Section, Card and Dialog have theirs. The level 1 is of PageHeader.",
  samples: [
    { title: "Level 2", show: () => <Heading level={2}>A part of the page</Heading> },
    { title: "Level 3", show: () => <Heading level={3}>A part of a part</Heading> },
    { title: "Level 4", show: () => <Heading level={4}>The smallest part</Heading> },
  ],
};
