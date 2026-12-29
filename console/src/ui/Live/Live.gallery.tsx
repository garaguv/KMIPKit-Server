import { useState } from "react";

import type { GalleryEntry } from "../gallery";
import { Stack } from "../Stack/Stack";
import { Live, type LiveProps } from "./Live";

function At({ state }: { state: LiveProps["live"]["state"] }) {
  const [at, setAt] = useState(() => Date.now() - 3000);
  const [now, setNow] = useState(state);
  return (
    <Live
      live={{
        at,
        state: now,
        onPause: (paused) => {
          setNow(paused ? "paused" : "on");
        },
      }}
      answer={{
        isFetching: false,
        refetch: () => {
          setAt(Date.now());
        },
      }}
    />
  );
}

export const gallery: GalleryEntry = {
  component: "Live",
  about:
    "Over a list that is brought up to date by itself, in the place of a RefreshButton. Which calls may be is said in #api.",
  samples: [
    {
      title: "It goes on, it is stopped, nobody answers, and there is too much",
      show: () => (
        <Stack gap="small">
          <At state="on" />
          <At state="paused" />
          <At state="failing" />
          <At state="long" />
        </Stack>
      ),
    },
  ],
};
