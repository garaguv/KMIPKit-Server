// src/app/Example.tsx breaks react/forbid-component-props: classOrStyle
import { Text } from "#ui";

export const example = <Text style={{ color: "red" }}>Example</Text>;
