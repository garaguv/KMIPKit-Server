import type { GalleryEntry } from "../gallery";
import { Link } from "../Link/Link";
import { EmptyState } from "./EmptyState";

export const gallery: GalleryEntry = {
  component: "EmptyState",
  about: "There is no data: what would be here, and what to do. DataView puts it.",
  samples: [
    {
      title: "With what to do",
      show: () => (
        <EmptyState
          title="No object matches"
          description="No object has the state and the name that were asked for."
          actions={<Link to="/objects">See every object</Link>}
        />
      ),
    },
  ],
};
