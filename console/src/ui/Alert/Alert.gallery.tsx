import { Button } from "../Button/Button";
import type { GalleryEntry } from "../gallery";
import { Stack } from "../Stack/Stack";
import { Text } from "../Text/Text";
import { Alert } from "./Alert";

export const gallery: GalleryEntry = {
  component: "Alert",
  about:
    "Something to know before going on, in the page until it is over. What is said once, after an action, is a toast; a view that could not be loaded is an ErrorState.",
  samples: [
    {
      title: "The answer for which the screen is opened, and the same when nothing is served",
      show: () => (
        <Stack>
          <Alert lead tone="success" title="The server is serving">
            <Text>Nothing is wrong.</Text>
          </Alert>
          <Alert lead filled tone="danger" title="The server is not serving">
            <Alert
              tone="danger"
              title="The catalogue does not answer"
              actions={<Button label="Try again" size="small" />}
            />
          </Alert>
        </Stack>
      ),
    },
    {
      title: "Filled, for what stops the server",
      show: () => (
        <Alert filled tone="danger" title="The catalogue does not answer.">
          <Text>Nothing is served until it does.</Text>
        </Alert>
      ),
    },
    {
      title: "Every state",
      show: () => (
        <Stack>
          <Alert tone="success" title="The configuration is valid." />
          <Alert tone="info" title="This node is not the one that compares.">
            <Text>Another node does it, and the result is the same in all of them.</Text>
          </Alert>
          <Alert tone="warning" title="The certificate of the server ends in 12 days." />
          <Alert
            tone="danger"
            title="The backend does not answer."
            actions={<Button label="Try again" size="small" />}
          >
            <Text>The keys cannot be used until it does.</Text>
          </Alert>
        </Stack>
      ),
    },
  ],
};
