import type { GalleryEntry } from "../gallery";
import { Inline } from "../Inline/Inline";
import { Text } from "../Text/Text";
import { EnvironmentLabel } from "./EnvironmentLabel";

export const gallery: GalleryEntry = {
  component: "EnvironmentLabel",
  about:
    "What the server is for, in the bar, with what has to be known of it behind. There is one, in src/app/.",
  samples: [
    {
      title: "One that is not to be trusted yet, and one that is only told",
      show: () => (
        <Inline>
          <EnvironmentLabel label="Not for production" tone="warning" title="Notices of the server">
            <Text>It has had no external audit.</Text>
          </EnvironmentLabel>
          <EnvironmentLabel label="Development" tone="neutral" title="Notices of the server">
            <Text>Its keys are for tests.</Text>
          </EnvironmentLabel>
        </Inline>
      ),
    },
  ],
};
