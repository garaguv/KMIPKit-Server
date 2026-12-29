import type { GalleryEntry } from "../gallery";
import { Lifecycle } from "./Lifecycle";

export const gallery: GalleryEntry = {
  component: "Lifecycle",
  about:
    "The life of one thing on a rail: what was, where it is now and what is to come, with the dates there are. For the page of a key. What happened to it, line by line, is an EventList.",
  samples: [
    {
      title: "In the middle of its life, with a date that is set",
      show: () => (
        <Lifecycle
          label="The life of a key in use"
          now={1}
          items={[
            { label: "Made", at: "2026-03-02T09:14:00Z" },
            {
              label: "Active",
              at: "2026-03-02T09:20:00Z",
              dates: [{ label: "Decrypts from", at: "2026-04-01T00:00:00Z" }],
            },
            { label: "Deactivated", at: "2030-03-02T09:20:00Z" },
            { label: "Destroyed" },
          ]}
        />
      ),
    },
    {
      title: "It ended badly",
      show: () => (
        <Lifecycle
          label="The life of a compromised key"
          now={2}
          items={[
            { label: "Made", at: "2026-03-02T09:14:00Z" },
            { label: "Active", at: "2026-03-02T09:20:00Z" },
            { label: "Compromised", at: "2026-11-20T03:02:00Z", tone: "danger" },
            { label: "Destroyed", at: null },
          ]}
        />
      ),
    },
  ],
};
