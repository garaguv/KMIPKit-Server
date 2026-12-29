import type { GalleryEntry } from "../gallery";
import { BarList } from "./BarList";

export const gallery: GalleryEntry = {
  component: "BarList",
  about:
    "One number for each of a few kinds, to compare them at a glance: a metric by one of its labels, or how many took how long. In the order in which they are looked for. If each has more than a number it is a Table.",
  samples: [
    {
      title: "A distribution: how long the requests took, with bars that stand where there is room",
      show: () => (
        <BarList
          upright
          label="Requests by how long they took, standing"
          items={[
            { label: "Up to 1 millisecond", short: "≤ 1 ms", value: 24 },
            { label: "Up to 2.5 milliseconds", short: "≤ 2.5 ms", value: 470 },
            { label: "Up to 5 milliseconds", short: "≤ 5 ms", value: 505 },
            { label: "Up to 10 milliseconds", short: "≤ 10 ms", value: 145 },
            { label: "Longer than 10 milliseconds", short: "> 10 ms", value: 3 },
          ]}
        />
      ),
    },
    {
      title: "Each goes to what it counts",
      show: () => (
        <BarList
          label="Objects by state"
          items={[
            { label: "Active", value: 1065, to: "/objects?state=Active" },
            { label: "Destroyed", value: 118, to: "/objects?state=Destroyed" },
          ]}
        />
      ),
    },
    {
      title: "How long the requests took",
      show: () => (
        <BarList
          label="Requests by how long they took"
          items={[
            { label: "Up to 1 millisecond", value: 24 },
            { label: "Up to 2.5 milliseconds", value: 470 },
            { label: "Up to 5 milliseconds", value: 505 },
            { label: "Up to 10 milliseconds", value: 145 },
            { label: "Longer", value: 0 },
          ]}
        />
      ),
    },
  ],
};
