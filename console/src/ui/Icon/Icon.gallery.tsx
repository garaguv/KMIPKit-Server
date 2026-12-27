import type { GalleryEntry } from "../gallery";
import { Inline } from "../Inline/Inline";
import { Stack } from "../Stack/Stack";
import { Text } from "../Text/Text";
import { Icon, iconNames } from "./Icon";

export const gallery: GalleryEntry = {
  component: "Icon",
  about:
    "A small drawing beside a text. Alone it needs a label, and to be pressed it is an IconButton.",
  samples: [
    {
      title: "Every icon",
      show: () => (
        <Inline gap="huge">
          {iconNames.map((name) => (
            <Stack key={name} gap="tiny">
              <Icon name={name} size="large" />
              <Text size="small" muted>
                {name}
              </Text>
            </Stack>
          ))}
        </Inline>
      ),
    },
    {
      title: "Its two sizes, and turning",
      show: () => (
        <Inline>
          <Icon name="objects" label="Medium" />
          <Icon name="objects" label="Large" size="large" />
          <Icon name="busy" label="Turning" turning />
        </Inline>
      ),
    },
  ],
};
