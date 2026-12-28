import type { GalleryEntry } from "../gallery";
import { Stack } from "../Stack/Stack";
import { Text } from "./Text";

export const gallery: GalleryEntry = {
  component: "Text",
  about:
    "A paragraph, or a piece of one with `inline`. It has no colour of a state: that is a StatusBadge or an Alert.",
  samples: [
    {
      title: "Every size",
      show: () => (
        <Stack gap="small">
          <Text size="small">Small: a detail under something else.</Text>
          <Text>Medium: the text of the page.</Text>
          <Text size="large">Large: a number or a sentence that matters more.</Text>
        </Stack>
      ),
    },
    {
      title: "Muted, strong, and one inside another",
      show: () => (
        <Text>
          The key has{" "}
          <Text inline strong>
            256
          </Text>{" "}
          <Text inline muted>
            bits
          </Text>
        </Text>
      ),
    },
    {
      title: "A long line stops where it is still easy to read, and a long word is cut",
      show: () => (
        <Stack gap="small">
          <Text>
            {"The server writes in the audit trail who asked for what, and how it ended. ".repeat(
              3,
            )}
          </Text>
          <Text>{"0123456789abcdef".repeat(12)}</Text>
        </Stack>
      ),
    },
  ],
};
