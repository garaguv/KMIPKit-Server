import { Button } from "../Button/Button";
import type { GalleryEntry } from "../gallery";
import { Text } from "../Text/Text";
import { Section } from "./Section";

export const gallery: GalleryEntry = {
  component: "Section",
  about:
    "A part of a page with its title, its line and its actions. In a box of its own it is a Card.",
  samples: [
    {
      title: "With everything",
      show: () => (
        <Section
          level={4}
          title="Links"
          description="The objects this one is tied to."
          actions={<Button label="Refresh" icon="refresh" />}
        >
          <Text>What the section has.</Text>
        </Section>
      ),
    },
    {
      title: "With a title only",
      show: () => (
        <Section level={4} title="Attributes">
          <Text>What the section has.</Text>
        </Section>
      ),
    },
  ],
};
