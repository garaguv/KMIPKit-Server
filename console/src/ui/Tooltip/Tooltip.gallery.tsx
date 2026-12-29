import type { GalleryEntry } from "../gallery";
import { StatusBadge } from "../StatusBadge/StatusBadge";
import { Text } from "../Text/Text";
import { Tooltip } from "./Tooltip";

export const gallery: GalleryEntry = {
  component: "Tooltip",
  about:
    "Explains a word to who asks for it. Nobody has to find it to use the page: what has to be known is a Text or an Alert.",
  samples: [
    {
      title: "In a text",
      show: () => (
        <Text>
          A key of the backend that no object has is{" "}
          <Tooltip hint="The key is in the backend and the catalogue has no object for it. Another program may have made it.">
            unknown
          </Tooltip>
          .
        </Text>
      ),
    },
    {
      title: "Of something that goes to where it is explained whole",
      show: () => (
        <Tooltip to="/" hint="It serves, and something needs a look.">
          <StatusBadge tone="warning" label="Available, with warnings" />
        </Tooltip>
      ),
    },
  ],
};
