import type { GalleryEntry } from "../gallery";
import { Stack } from "../Stack/Stack";
import { ErrorState } from "./ErrorState";

const nothing = () => undefined;
const error = Object.assign(new Error("The catalogue does not answer."), {
  code: "catalogue_unavailable",
});

export const gallery: GalleryEntry = {
  component: "ErrorState",
  about: "Something that could not be shown, why, and the way to try again. DataView puts it.",
  samples: [
    {
      title: "With the code of the server and without it, and trying again",
      show: () => (
        <Stack gap="small">
          <ErrorState title="Could not load the objects" error={error} onRetry={nothing} />
          <ErrorState title="Could not load the objects" error={error} onRetry={nothing} busy />
          <ErrorState title="Could not draw this screen" error={new Error("No answer.")} />
        </Stack>
      ),
    },
  ],
};
