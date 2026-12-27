// src/features/example/Example.tsx breaks no-restricted-syntax: texts
import { Section, Text } from "#ui";

export const example = (name: string) => (
  <Section title={`About ${name}`}>
    <Text>{name}</Text>
  </Section>
);
