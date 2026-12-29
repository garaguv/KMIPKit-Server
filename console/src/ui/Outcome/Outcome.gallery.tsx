import type { GalleryEntry } from "../gallery";
import { Stack } from "../Stack/Stack";
import { Outcome } from "./Outcome";

export const gallery: GalleryEntry = {
  component: "Outcome",
  about:
    "How a line of the audit trail ended, in every list that has them: the `status` of an EventList.",
  samples: [
    {
      title: "Well, badly, not known, and only about to be tried",
      show: () => (
        <Stack gap="small">
          <Outcome>success</Outcome>
          <Outcome>failed: PermissionDenied</Outcome>
          <Outcome>unknown: the backend did not answer</Outcome>
          <Outcome>{null}</Outcome>
        </Stack>
      ),
    },
  ],
};
