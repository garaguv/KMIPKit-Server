import type { GalleryEntry } from "../gallery";
import { Prose } from "./Prose";

export const gallery: GalleryEntry = {
  component: "Prose",
  about:
    "What the server explains in more than a line: the description, the warning or the summary of a setting. A sentence of the page is a Text.",
  samples: [
    {
      title: "Two paragraphs, with values",
      show: () => (
        <Prose fromServer>
          {
            "Where it listens. With `0.0.0.0` it is every address of the machine.\n\nIt needs `console.address`, and a client with `console: look`."
          }
        </Prose>
      ),
    },
    {
      title: "Under what it explains",
      show: () => <Prose muted>{"More is *Server Limit Exceeded*, in `limits`."}</Prose>,
    },
  ],
};
