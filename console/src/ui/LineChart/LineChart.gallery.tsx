import type { GalleryEntry } from "../gallery";
import { Grid } from "../Grid/Grid";
import { LineChart } from "./LineChart";

const points = [12, 14, 13, 18, 25, 22, 19, 21, 20, 34, 31, 28].map((value, at) => ({
  at: new Date(Date.UTC(2026, 11, 27, 18, 20, at * 15)).toISOString(),
  value,
}));

export const gallery: GalleryEntry = {
  component: "LineChart",
  about:
    "How a number went, with what the page saw since it was opened. A number of now is a StatList. The counters of the server only grow: what is drawn is how much they grew.",
  samples: [
    {
      title: "A number that is asked for every 15 seconds",
      show: () => <LineChart label="Requests in 15 seconds" points={points} />,
    },
    {
      title: "The one that leads its screen",
      show: () => <LineChart size="large" label="Requests in a minute" points={points} />,
    },
    {
      title: "Beside others, quiet; and one that says what is known before its line comes",
      show: () => (
        <Grid>
          <LineChart size="small" label="Calls in the plugin" points={points} />
          <LineChart
            size="small"
            label="Connections let in, in a minute"
            points={[]}
            waiting="1,834 since it started"
          />
        </Grid>
      ),
    },
    {
      title: "The first one came, and there is no line yet",
      show: () => <LineChart label="Requests in 15 seconds" points={points.slice(0, 1)} />,
    },
    {
      title: "It is always 0",
      show: () => (
        <LineChart label="Calls that wait" points={points.map((it) => ({ ...it, value: 0 }))} />
      ),
    },
  ],
};
