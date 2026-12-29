import type { GalleryEntry } from "../gallery";
import { ObjectName } from "./ObjectName";

const id = "7f1c7f0e-2f0e-4b53-9d1c-1d5a0c3e8a11";

export const gallery: GalleryEntry = {
  component: "ObjectName",
  about:
    "An object where it is named: in a list, in a link of another, in an answer. A list of objects with what is known of each is an ObjectTable, which has it inside.",
  samples: [
    {
      title: "With its name, and the way to its page",
      show: () => (
        <ObjectName id={id} names={["payroll 2026"]} state="Active" to={`/objects/${id}`} />
      ),
    },
    { title: "Where only its identifier is known", show: () => <ObjectName id={id} /> },
  ],
};
