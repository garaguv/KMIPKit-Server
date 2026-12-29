import type { GalleryEntry } from "../gallery";
import { Stack } from "../Stack/Stack";
import { Meter } from "./Meter";

export const gallery: GalleryEntry = {
  component: "Meter",
  about:
    "How full something is that may be full: a disk, the memory, the connections. What is being done and will end is a Progress.",
  samples: [
    {
      title: "With room, nearly full, full, and one that nobody knows",
      show: () => (
        <Stack>
          <Meter label="Memory" value="6 GB of 16.6 GB" part={0.36} hint="The server has 148 MB" />
          <Meter label="Disk of the audit trail" value="83%" part={0.83} />
          <Meter label="Connections" value="250 of 256" part={0.98} />
          <Meter label="Processor" value="Not known here" />
        </Stack>
      ),
    },
  ],
};
