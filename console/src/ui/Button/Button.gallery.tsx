import type { GalleryEntry } from "../gallery";
import { Inline } from "../Inline/Inline";
import { Button } from "./Button";

export const gallery: GalleryEntry = {
  component: "Button",
  about:
    "Does something here. What goes to another screen is a Link, and what only has an icon is an IconButton.",
  samples: [
    {
      title:
        "Its tones: one accent in each view, quiet for what is seldom pressed, danger for what destroys or opens something",
      show: () => (
        <Inline>
          <Button label="Refresh" />
          <Button label="Save" tone="accent" />
          <Button label="Clear the filters" tone="quiet" />
          <Button label="Destroy" tone="danger" />
        </Inline>
      ),
    },
    {
      title: "With an icon, and small",
      show: () => (
        <Inline>
          <Button label="Refresh" icon="refresh" />
          <Button label="Refresh" icon="refresh" size="small" />
        </Inline>
      ),
    },
    {
      title: "What shows and hides what is under it",
      show: () => (
        <Inline>
          <Button label="More filters" tone="quiet" icon="chevron-down" expanded={false} />
          <Button label="More filters: 2 in use" tone="quiet" icon="chevron-down" expanded />
        </Inline>
      ),
    },
    {
      title: "Busy, done and disabled",
      show: () => (
        <Inline>
          <Button label="Saving" tone="accent" busy />
          <Button label="Comparing" busy />
          <Button label="Saved" tone="accent" done />
          <Button label="Save" tone="accent" disabled />
          <Button label="Refresh" disabled />
        </Inline>
      ),
    },
  ],
};
