import type { GalleryEntry } from "../gallery";
import { Inline } from "../Inline/Inline";
import { Text } from "../Text/Text";
import { CopyButton } from "./CopyButton";

export const gallery: GalleryEntry = {
  component: "CopyButton",
  about:
    "Copies something. An Identifier, a Diff and a JsonTree have theirs. In a Table whose rows are links it goes in the actions of the row.",
  samples: [
    {
      title: "Press it to see how it says that it copied",
      show: () => (
        <Inline>
          <Text inline>CN=app, O=Example</Text>
          <CopyButton label="Copy the subject" text="CN=app, O=Example" />
        </Inline>
      ),
    },
  ],
};
