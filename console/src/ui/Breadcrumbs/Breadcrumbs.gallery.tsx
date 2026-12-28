import type { GalleryEntry } from "../gallery";
import { Breadcrumbs } from "./Breadcrumbs";

export const gallery: GalleryEntry = {
  component: "Breadcrumbs",
  about:
    "For the page of one thing, which is inside of a list. A screen of the navigation has none.",
  samples: [
    {
      title: "An object inside of its list",
      show: () => (
        <Breadcrumbs items={[{ label: "Objects", to: "/objects" }]} here="payroll 2026" />
      ),
    },
  ],
};
