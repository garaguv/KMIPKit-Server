import type { GalleryEntry } from "../gallery";
import { Stack } from "../Stack/Stack";
import { Text } from "../Text/Text";
import { Divider } from "./Divider";

export const gallery: GalleryEntry = {
  component: "Divider",
  about:
    "A line between two groups. A space is enough most of the time; a title is better: Section.",
  samples: [
    {
      title: "Between two texts",
      show: () => (
        <Stack>
          <Text>What is over the line.</Text>
          <Divider />
          <Text>What is under it.</Text>
        </Stack>
      ),
    },
  ],
};
