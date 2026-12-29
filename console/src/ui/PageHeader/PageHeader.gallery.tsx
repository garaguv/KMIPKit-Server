import { Button } from "../Button/Button";
import type { GalleryEntry } from "../gallery";
import { KeyMark } from "../KeyMark/KeyMark";
import { StatusBadge } from "../StatusBadge/StatusBadge";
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
    {
      title: "Of one thing: what it is known by, and how it is",
      show: () => (
        <PageHeader
          title="payroll 2026"
          description="SymmetricKey, AES 256"
          mark={<KeyMark identifier="payroll" state="Active" size="large" />}
          status={<StatusBadge kind="state" name="Active" />}
        />
      ),
    },
  ],
};
