import type { GalleryEntry } from "../gallery";
import { Jump } from "./Jump";

export const gallery: GalleryEntry = {
  component: "Jump",
  about:
    "Goes to a screen or to a thing by its name, from anywhere. The console has one, in the bar of AppShell: Ctrl+K and / open it, and here they open the two at once.",
  samples: [
    {
      title: "Its button, and what it opens",
      show: () => (
        <Jump
          hint="A component by its name, or anything."
          places={[
            { label: "Overview", icon: "overview", to: "/" },
            { label: "Objects", icon: "objects", to: "/objects", group: "Keys" },
          ]}
          otherwise={(text) => [
            {
              label: `The object ${text}`,
              icon: "objects",
              to: `/objects/${encodeURIComponent(text)}`,
            },
          ]}
        />
      ),
    },
  ],
};
