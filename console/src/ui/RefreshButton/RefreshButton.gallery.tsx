import type { GalleryEntry } from "../gallery";
import { Inline } from "../Inline/Inline";
import { RefreshButton } from "./RefreshButton";

const refetch = () => undefined;

export const gallery: GalleryEntry = {
  component: "RefreshButton",
  about:
    "Asks for the data of a view again, from the actions of its PageHeader or its Section. The page never does it by itself.",
  samples: [
    {
      title: "Waiting to be pressed, and asking",
      show: () => (
        <Inline>
          <RefreshButton answer={{ isFetching: false, refetch }} />
          <RefreshButton answer={{ isFetching: true, refetch }} />
        </Inline>
      ),
    },
  ],
};
