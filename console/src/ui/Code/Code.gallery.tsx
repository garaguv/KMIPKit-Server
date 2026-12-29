import type { GalleryEntry } from "../gallery";
import { Text } from "../Text/Text";
import { Code } from "./Code";

export const gallery: GalleryEntry = {
  component: "Code",
  about:
    "What is copied letter by letter: an identifier, a fingerprint, a value, the name of a setting.",
  samples: [
    {
      title: "In a text",
      show: () => (
        <Text>
          The setting is <Code>console.address</Code>, and the object{" "}
          <Code>7f1c7f0e-2f0e-4b53-9d1c-1d5a0c3e8a11</Code>.
        </Text>
      ),
    },
    { title: "Quiet, under a name", show: () => <Code quiet>console.address</Code> },
    {
      title: "Quiet, for the name in KMIP of what has a word beside it",
      show: () => (
        <Text>
          What it may be used for <Code quiet>CryptographicUsageMask</Code>
        </Text>
      ),
    },
    {
      title: "A block",
      show: () => (
        <Code block label="An example of the configuration">
          {"console:\n  address: 127.0.0.1:8443\n  session_idle_seconds: 900\n"}
        </Code>
      ),
    },
  ],
};
