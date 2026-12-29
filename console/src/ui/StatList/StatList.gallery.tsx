import type { GalleryEntry } from "../gallery";
import { Link } from "../Link/Link";
import { StatList } from "./StatList";

export const gallery: GalleryEntry = {
  component: "StatList",
  about:
    "The few numbers for which one opens a screen. If there are more than six, they are not a few: a Table or a KeyValueList.",
  samples: [
    {
      title: "One leads, and the others are quiet",
      show: () => (
        <StatList
          items={[
            { label: "Different", value: "3", tone: "warning", lead: true },
            { label: "Compared", value: "1,200" },
            { label: "Only in the catalogue", value: "1" },
          ]}
        />
      ),
    },
    {
      title: "Inside of a Card, with no box of its own",
      show: () => (
        <StatList
          plain
          items={[
            { label: "Half of them", value: "Up to 2.5 milliseconds", lead: true },
            { label: "On average", value: "4.1 milliseconds" },
          ]}
        />
      ),
    },
    {
      title: "With a hint, with a state, and with a link to what is counted",
      show: () => (
        <StatList
          items={[
            { label: "Objects", value: "1,200" },
            { label: "Calls to the backend", value: "1", hint: "of 64 at once" },
            {
              label: "Keys that are gone",
              value: <Link to="/objects?key_gone=true">1</Link>,
              tone: "warning",
            },
            { label: "Audit lines that wait", value: "0", tone: "success" },
          ]}
        />
      ),
    },
  ],
};
