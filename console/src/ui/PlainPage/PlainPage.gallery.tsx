import type { GalleryEntry } from "../gallery";
import { Text } from "../Text/Text";
import { PlainPage } from "./PlainPage";

export const gallery: GalleryEntry = {
  component: "PlainPage",
  about:
    "A page with nothing around, for before there is somebody: signing in, or why the console cannot be used. Every other screen is inside AppShell.",
  samples: [
    {
      title: "A page that says something",
      page: true,
      show: () => (
        <PlainPage product="Example KMS" title="This page is not for this certificate">
          <Text>Ask whoever runs the server for the console.</Text>
        </PlainPage>
      ),
    },
  ],
};
