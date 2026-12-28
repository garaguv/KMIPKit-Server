import type { GalleryEntry } from "../gallery";
import { DownloadButton } from "./DownloadButton";

export const gallery: GalleryEntry = {
  component: "DownloadButton",
  about:
    "Saves in a file what the page has already: a change, a certificate. What has to be asked for, or may be a secret, is saved with `saveFile` when a ConfirmDialog is confirmed. A short text is copied with a CopyButton.",
  samples: [
    {
      title: "A file of a text",
      show: () => <DownloadButton label="Download the change" file="change.diff" content="@@" />,
    },
  ],
};
