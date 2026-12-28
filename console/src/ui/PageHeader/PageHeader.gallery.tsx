import { Button } from "../Button/Button";
import type { GalleryEntry } from "../gallery";
import { PageHeader } from "./PageHeader";

export const gallery: GalleryEntry = {
  component: "PageHeader",
  about:
    "The first thing of every screen, once, and outside of its DataView: the focus goes to its title when the route changes.",
  samples: [
    {
      title: "With everything",
      show: () => (
        <PageHeader
          title="A screen"
          description="What it is for, in a line."
          actions={<Button label="An action" tone="accent" />}
        />
      ),
    },
  ],
};
