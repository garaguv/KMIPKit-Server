import { useState } from "react";

import type { GalleryEntry } from "../gallery";
import { ListFoot } from "./ListFoot";

const nothing = () => undefined;
const error = Object.assign(new Error("The catalogue does not answer."), {
  code: "catalogue_unavailable",
});

function Sample() {
  const [pages, setPages] = useState(1);
  return (
    <ListFoot
      shown={pages * 50}
      found={{ count: 150, or_more: false }}
      more={pages < 3}
      onMore={() => {
        setPages(pages + 1);
      }}
    />
  );
}

export const gallery: GalleryEntry = {
  component: "ListFoot",
  about:
    "Under every list of the server that has a `next`: a Table or an EventList. Nothing asks for the next page by itself, because each question is written in the audit trail.",
  samples: [
    { title: "Press it until there are no more", show: () => <Sample /> },
    {
      title: "The server stopped counting",
      show: () => (
        <ListFoot shown={50} found={{ count: 10000, or_more: true }} more onMore={nothing} />
      ),
    },
    {
      title: "It looked at many and found few",
      show: () => (
        <ListFoot
          shown={2}
          more
          onMore={nothing}
          hint="Looked at 100,000 lines, back to 3 May 2026."
        />
      ),
    },
    {
      title: "It is being asked for",
      show: () => <ListFoot shown={50} more busy onMore={nothing} />,
    },
    { title: "It failed", show: () => <ListFoot shown={50} more error={error} onMore={nothing} /> },
    {
      title: "There are no more",
      show: () => <ListFoot shown={8} more={false} onMore={nothing} />,
    },
  ],
};
