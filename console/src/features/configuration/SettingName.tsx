import { Code, Inline, Text } from "#ui";

import { useSay } from "./around";
import type { Setting } from "./settings";

export interface SettingNameProps {
  /** `undefined` if the server does not describe it: then it has its place alone. */
  setting: Setting | undefined;
  path: string;
}

/** A setting in a row: what it is in plain words, and quiet beside it its place in the file. */
export function SettingName({ setting, path }: SettingNameProps) {
  const say = useSay();
  if (setting === undefined) return <Code>{path}</Code>;
  return (
    <Inline>
      <Text inline>{say.words(setting).name}</Text> <Code quiet>{path}</Code>
    </Inline>
  );
}
