import { cut, visible } from "#lib/visible";

import { Text } from "../Text/Text";
import { useTexts } from "../texts";

export interface TenantNameProps {
  /** Without it there is nothing to say, and nothing is drawn: the server has one tenant. */
  children: string | undefined;
}

/** The tenant of something, quietly: under its client or, where no client is said, under its object. */
export function TenantName({ children }: TenantNameProps) {
  const t = useTexts();
  if (children === undefined) return null;
  return (
    <Text inline size="small" muted>
      {t.tenant(cut(visible(children)))}
    </Text>
  );
}
