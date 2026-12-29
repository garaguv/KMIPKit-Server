import type { GalleryEntry } from "../gallery";
import { Text } from "../Text/Text";

export const gallery: GalleryEntry = {
  component: "AppShell",
  about:
    "What is around every screen: the navigation, the bar, who is here, and the link that skips them. src/app/ has the one there is, and a new screen gets into it with a line of src/app/screens.tsx.",
  samples: [
    {
      title: "It is what is around this page",
      show: () => (
        <Text>
          Make the window narrow to see the navigation with its icons alone, and narrower to see it
          in a menu. Press Tab at the start of the page to see the link that skips to the content.
        </Text>
      ),
    },
  ],
};
