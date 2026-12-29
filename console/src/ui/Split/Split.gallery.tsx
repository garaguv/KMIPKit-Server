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
    {
      title: "An aside longer than what is beside it, and what comes next",
      show: () => (
        <Split
          aside={
            <Section level={4} title="What to watch">
              <KeyValueList
                aside
                items={["One", "Two", "Three", "Four", "Five"].map((label) => ({
                  label,
                  value: "Fine",
                }))}
              />
            </Section>
          }
          after={
            <Section level={4} title="Each of them">
              <Text>It begins under the first part, and not under the aside.</Text>
            </Section>
          }
        >
          <Section level={4} title="How many">
            <Text>Short.</Text>
          </Section>
        </Split>
      ),
    },
    {
      title: "A form, and beside it what will come of it, which stays in sight",
      show: () => (
        <Split
          follows
          aside={
            <Section level={4} title="What will be made">
              <Text>A 256-bit AES key.</Text>
            </Section>
          }
        >
          <Section level={4} title="What it is">
            <Text>The controls.</Text>
          </Section>
        </Split>
      ),
    },
  ],
};
