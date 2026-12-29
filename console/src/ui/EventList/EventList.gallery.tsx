import type { GalleryEntry } from "../gallery";
import { Identifier } from "../Identifier/Identifier";
import { KeyValueList } from "../KeyValueList/KeyValueList";
import { Moment } from "../Moment/Moment";
import { StatusBadge } from "../StatusBadge/StatusBadge";
import { EventList } from "./EventList";

const id = "91b2e7d4-05fa-4f63-b1c8-7d2e9a604f13";
const details = (at: string) => (
  <KeyValueList
    items={[
      { label: "At", value: <Moment at={at} exact /> },
      { label: "Object", value: <Identifier to={`/objects/${id}`}>{id}</Identifier> },
      {
        label: "Hash of the line",
        value: (
          <Identifier>9a42b5bb459765696a7d3ec08796d0775c3021886279295d460495c5c5d8a66f</Identifier>
        ),
      },
    ]}
  />
);

export const gallery: GalleryEntry = {
  component: "EventList",
  about:
    "What happened, in time: the audit trail, or what is open in the journal. Things that are there, and did not happen, are a Table. `outcomeOf` of #lib/outcome takes apart how a line ended.",
  samples: [
    {
      title: "Lines of the audit trail, each day with its title",
      show: () => (
        <EventList
          label="The audit trail"
          byDay
          items={[
            {
              key: "4",
              at: "2026-12-27T18:20:30.118302Z",
              title: "Signature Verify",
              who: "app",
              about: id,
              status: <StatusBadge kind="outcome" name="success" />,
              details: details("2026-12-27T18:20:30.118302Z"),
            },
            {
              key: "3",
              at: "2026-12-27T18:19:58.002716Z",
              title: "Get",
              who: "reports, (unknown)",
              status: <StatusBadge kind="outcome" name="failed" />,
              details: details("2026-12-27T18:19:58.002716Z"),
            },
            {
              key: "2",
              at: "2026-12-27T18:18:41.530864Z",
              title: "Create",
              who: "app",
              about: id,
              status: <StatusBadge kind="outcome" name="intention" />,
              details: details("2026-12-27T18:18:41.530864Z"),
            },
            {
              key: "1",
              at: "2026-12-25T18:02:10.226001Z",
              title: "journal: Destroy",
              who: "The server",
              about: id,
              status: <StatusBadge kind="outcome" name="unknown" />,
              details: details("2026-12-25T18:02:10.226001Z"),
            },
          ]}
        />
      ),
    },
    {
      title: "What is open in the journal: nobody is known",
      show: () => (
        <EventList
          label="What is half done"
          items={[
            {
              key: "20417",
              at: "2026-12-27T18:20:21Z",
              title: "Creating a key",
              about: id,
              status: <StatusBadge tone="warning" label="Tried 2 times" />,
              details: details("2026-12-27T18:20:21Z"),
            },
          ]}
        />
      ),
    },
    {
      title: "Those of one thing",
      show: () => (
        <EventList
          label="The audit trail of this object"
          items={[
            {
              key: "1",
              at: "2026-12-27T18:18:41.553109Z",
              title: "Create",
              who: "app",
              status: <StatusBadge kind="outcome" name="success" />,
              details: details("2026-12-27T18:18:41.553109Z"),
            },
          ]}
        />
      ),
    },
  ],
};
