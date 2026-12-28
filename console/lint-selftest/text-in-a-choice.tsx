// src/app/Example.tsx breaks no-restricted-syntax: texts
import { Text } from "#ui";

export const example = (serving: boolean) => <Text>{serving ? "Serving" : "Stopped"}</Text>;
