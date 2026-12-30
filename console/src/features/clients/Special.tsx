import type { Schemas } from "#api";
import { Inline, StatusBadge, Text } from "#ui";

import { opensSomething } from "./groups";
import { useTexts } from "./texts";

type Client = Schemas["Client"];

/** Whether it may do something besides its operations, which most clients may not. */
export const hasSpecial = ({ console, process_with_keys, wrapped_keys }: Client) =>
  console !== null || process_with_keys.length > 0 || wrapped_keys.length > 0;

/** What it may do besides its operations, in a word each. */
export function Special({
  client: { console, process_with_keys, wrapped_keys, operations },
}: {
  client: Client;
}) {
  const t = useTexts();
  const isUsed = opensSomething(operations);
  return (
    <Inline gap="medium">
      {console !== null && (
        <StatusBadge
          tone={console === "change" ? "info" : "neutral"}
          label={t.special.console[console].short}
        />
      )}
      {process_with_keys.length > 0 && (
        <StatusBadge
          tone={isUsed ? "warning" : "neutral"}
          label={isUsed ? t.special.keys.opens : t.special.keys.unused}
        />
      )}
      {wrapped_keys.map((what) => (
        <StatusBadge key={what} tone="warning" label={t.special.wrapped[what].short} />
      ))}
    </Inline>
  );
}

/** Whether it is connected with this node now, and how many times. */
export function Connected({ connections }: Pick<Client, "connections">) {
  const t = useTexts();
  return connections === 0 ? (
    <Text muted>{t.connections.closed}</Text>
  ) : (
    <StatusBadge tone="success" label={t.connections.now(connections)} />
  );
}
