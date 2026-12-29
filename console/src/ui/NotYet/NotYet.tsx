import { useNamed } from "#i18n";

import { Text } from "../Text/Text";

/** In the place of what the contract has and this server does not do yet: it is no error, and there is nothing to try again. */
export function NotYet() {
  const named = useNamed();
  return <Text muted>{named("error", "no_such_call", "")}</Text>;
}
