import { Badge } from "../Badge/Badge";
import type { GalleryEntry } from "../gallery";
import { Inline } from "../Inline/Inline";
import { Stack } from "./Stack";

export const gallery: GalleryEntry = {
  component: "Stack",
  about:
    "Puts things one under another. The space between them is its own: no component puts any around itself.",
  samples: [
    {
      title: "Every gap",
      show: () => (
        <Inline gap="huge" align="start">
          {(["none", "tiny", "small", "medium", "large", "huge"] as const).map((gap) => (
            <Stack key={gap} gap={gap}>
              <Badge label={gap} />
              <Badge label={gap} />
              <Badge label={gap} />
            </Stack>
          ))}
        </Inline>
      ),
    },
    {
      title: "With a line between them",
      show: () => (
        <Stack divided gap="huge">
          <Badge label="one" />
          <Badge label="two" />
        </Stack>
      ),
    },
  ],
};
