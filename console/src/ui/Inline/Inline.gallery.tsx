import { Badge } from "../Badge/Badge";
import { Button } from "../Button/Button";
import type { GalleryEntry } from "../gallery";
import { Stack } from "../Stack/Stack";
import { Inline } from "./Inline";

export const gallery: GalleryEntry = {
  component: "Inline",
  about: "Puts things one beside another, and in more lines when they do not fit.",
  samples: [
    {
      title: "Where things of different heights are put",
      show: () => (
        <Stack>
          {(["start", "center", "end"] as const).map((align) => (
            <Inline key={align} align={align}>
              <Button label="A button" />
              <Badge label={align} />
            </Inline>
          ))}
        </Stack>
      ),
    },
    {
      title: "The space between the first and the last",
      show: () => (
        <Inline justify="between">
          <Badge label="First" />
          <Badge label="Last" />
        </Inline>
      ),
    },
  ],
};
