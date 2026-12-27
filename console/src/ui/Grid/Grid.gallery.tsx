import { Card } from "../Card/Card";
import type { GalleryEntry } from "../gallery";
import { Text } from "../Text/Text";
import { Grid } from "./Grid";

export const gallery: GalleryEntry = {
  component: "Grid",
  about: "Puts things, cards most often, in as many columns of the same width as fit.",
  samples: [
    {
      title: "Five cards",
      show: () => (
        <Grid>
          {["One", "Two", "Three", "Four", "Five"].map((title) => (
            <Card key={title} title={title} level={4}>
              <Text>As wide as the others.</Text>
            </Card>
          ))}
        </Grid>
      ),
    },
  ],
};
