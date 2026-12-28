import type { GalleryEntry } from "../gallery";
import { DownloadButton } from "./DownloadButton";

export const gallery: GalleryEntry = {
  component: "DownloadButton",
  about:
    "Saves something in a file: a certificate, a public key, and what may leave the server and is never drawn. A short text is copied with a CopyButton.",
  samples: [
    {
      title: "A file of a text",
      show: () => <DownloadButton label="Download the change" file="change.diff" content="@@" />,
    },
  ],
};
