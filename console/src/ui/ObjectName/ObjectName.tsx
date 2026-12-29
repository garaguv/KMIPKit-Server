import type { ConsolePath } from "#lib/path";
import type { StableName } from "#lib/sentence";

import { classes } from "../classes";
import { Identifier } from "../Identifier/Identifier";
import { KeyMark } from "../KeyMark/KeyMark";
import { Name } from "../Name/Name";
import { TenantName } from "../TenantName/TenantName";
import styles from "./ObjectName.module.css";

export interface ObjectNameProps {
  /** Its Unique Identifier. */
  id: string;
  /** Its names. Without them only its identifier is said: it has none, or nobody told them here. */
  names?: readonly string[] | undefined;
  /** Its state, for its mark, if it is known here. A StatusBadge says it in words. */
  state?: StableName | undefined;
  /** Its tenant, where no client is said beside it: what `useTenants().of` gives. */
  tenant?: string | undefined;
  /** Its page, where one goes there from here and the row is not pressed whole. */
  to?: ConsolePath | undefined;
}

/** An object, the same in every place where one is named: its mark, its name, and its identifier under it. */
export function ObjectName({ id, names = [], state, tenant, to }: ObjectNameProps) {
  const hasName = names.length > 0;
  return (
    <span className={styles.object}>
      <KeyMark identifier={id} state={state} />
      <span className={styles.names}>
        {hasName && <Name>{names.join(", ")}</Name>}
        <span className={classes(hasName && styles.under)}>
          <Identifier to={to}>{id}</Identifier>
        </span>
        <TenantName>{tenant}</TenantName>
      </span>
    </span>
  );
}
