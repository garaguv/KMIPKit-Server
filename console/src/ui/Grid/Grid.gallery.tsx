import { BarList } from "../BarList/BarList";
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
    {
      title: "Few things that fill the width",
      show: () => (
        <Grid fill>
          {["One", "Two"].map((title) => (
            <Card key={title} title={title} level={4}>
              <Text>Half of what there is.</Text>
            </Card>
          ))}
        </Grid>
      ),
    },
    {
      title: "Large columns, for what has long labels",
      show: () => (
        <Grid size="large">
          {["One", "Two", "Three"].map((title) => (
            <Card key={title} title={title} level={4}>
              <BarList
                label={title}
                items={[
                  { label: "Get", value: 12 },
                  { label: "Get · AuthenticationNotSuccessful", value: 3 },
                ]}
              />
            </Card>
          ))}
        </Grid>
      ),
    },
  ],
};
