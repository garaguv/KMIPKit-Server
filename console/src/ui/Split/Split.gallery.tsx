import type { GalleryEntry } from "../gallery";
import { KeyValueList } from "../KeyValueList/KeyValueList";
import { Section } from "../Section/Section";
import { Text } from "../Text/Text";
import { Split } from "./Split";

export const gallery: GalleryEntry = {
  component: "Split",
  about:
    "Two columns: what one works with, and its facts in a narrow one beside it, not over it. With less than 960 px for both, the facts go under. Things of the same weight are a Grid.",
  samples: [
    {
      title: "The parts of a thing, and its facts",
      show: () => (
        <Split
          aside={
            <Section level={4} title="Facts">
              <KeyValueList
                aside
                items={[
                  { label: "Type", value: "SymmetricKey" },
                  { label: "Algorithm", value: "AES" },
                  { label: "Bits", value: "256" },
                ]}
              />
            </Section>
          }
        >
          <Section level={4} title="Attributes">
            <Text>What one came for.</Text>
          </Section>
        </Split>
      ),
    },
  ],
};
