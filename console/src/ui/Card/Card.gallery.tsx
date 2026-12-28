import { Button } from "../Button/Button";
import type { GalleryEntry } from "../gallery";
import { Text } from "../Text/Text";
import { Card } from "./Card";

export const gallery: GalleryEntry = {
  component: "Card",
  about:
    "A thing in a box, one among others. A part of the page that is not in a box is a Section.",
  samples: [
    {
      title: "With everything",
      show: () => (
        <Card
          level={4}
          title="Backend"
          description="Where the keys are."
          actions={<Button label="Refresh" size="small" />}
        >
          <Text>What the card has.</Text>
        </Card>
      ),
    },
  ],
};
