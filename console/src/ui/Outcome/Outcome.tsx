import { useNamed } from "#i18n";
import { outcomeOf } from "#lib/outcome";

import { Inline } from "../Inline/Inline";
import { StatusBadge } from "../StatusBadge/StatusBadge";
import { Text } from "../Text/Text";

export interface OutcomeProps {
  /** As the line of the audit trail has it: `failed: PermissionDenied`. `null` is that it was only about to be tried. */
  children: string | null;
}

/** How a line of the audit trail ended. That it went well is the usual, and is said quietly; if it did not, why. */
export function Outcome({ children }: OutcomeProps) {
  const named = useNamed();
  const { name, why } = outcomeOf(children);
  if (name === "success")
    return (
      <Text inline muted>
        {named("outcome", name, name)}
      </Text>
    );
  return (
    <Inline gap="tiny">
      {name !== undefined && <StatusBadge kind="outcome" name={name} />}
      {why !== undefined && (
        <Text size="small" inline fromServer>
          {why}
        </Text>
      )}
    </Inline>
  );
}
