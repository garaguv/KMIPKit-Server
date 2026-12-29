import type { GalleryEntry } from "../gallery";
import { Stack } from "../Stack/Stack";
import { Logo } from "./Logo";

export const gallery: GalleryEntry = {
  component: "Logo",
  about:
    "The mark and the name that the server gives itself, which each vendor has its own of. AppShell and PlainPage have it: a screen needs none.",
  samples: [
    {
      title: "In the bar, over a page, and where one signs in",
      show: () => (
        <Stack gap="huge">
          <Logo size="small" product="Example KMS" />
          <Logo product="Example KMS" />
          <Logo size="large" product="Example KMS" />
        </Stack>
      ),
    },
    { title: "Before the server says its name", show: () => <Logo /> },
  ],
};
