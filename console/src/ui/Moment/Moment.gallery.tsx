import type { GalleryEntry } from "../gallery";
import { KeyValueList } from "../KeyValueList/KeyValueList";
import { Moment } from "./Moment";

export const gallery: GalleryEntry = {
  component: "Moment",
  about:
    "When something happened, or will. A length of time is a text: `duration` of useFormats(), as a size is `size`.",
  samples: [
    {
      title: "In a list, and in the details of one thing",
      show: () => (
        <KeyValueList
          items={[
            { label: "In a list", value: <Moment at="2026-12-27T18:20:32.904417Z" /> },
            {
              label: "In a row of a list",
              value: <Moment at="2026-12-27T18:20:32.904417Z" dateOnly />,
            },
            { label: "Exact", value: <Moment at="2026-12-27T18:20:32.904417Z" exact /> },
            {
              label: "Under the title of its day",
              value: <Moment at="2026-12-27T18:20:32.904417Z" timeOnly />,
            },
            { label: "What is to come", value: <Moment at="2099-01-01T00:00:00Z" /> },
            { label: "What is not a date", value: <Moment at="unknown" /> },
          ]}
        />
      ),
    },
  ],
};
