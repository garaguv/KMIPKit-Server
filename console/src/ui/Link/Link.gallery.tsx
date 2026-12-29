import type { GalleryEntry } from "../gallery";
import { Text } from "../Text/Text";
import { Link } from "./Link";

export const gallery: GalleryEntry = {
  component: "Link",
  about:
    "Goes to another screen of the console. What does something is a Button. A text of the server is never an address.",
  samples: [
    {
      title: "In a text",
      show: () => (
        <Text>
          What is waiting is in <Link to="/journal">the journal</Link>.
        </Text>
      ),
    },
    {
      title: "Where something is done with the thing of this screen",
      show: () => (
        <Link to="/kmip/use/Encrypt" asButton>
          Encrypt
        </Link>
      ),
    },
    {
      title: "An address of another place is only a text",
      show: () => <Link to="//example.com">example.com</Link>,
    },
  ],
};
