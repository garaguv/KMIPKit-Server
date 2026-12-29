import type { ReactNode } from "react";

import { still } from "#lib/visible";

import { classes } from "../classes";
import { Nothing } from "../Nothing";
import styles from "./KeyValueList.module.css";

export interface KeyValue {
  /** What tells it from the others, when two have the same label. */
  key?: string | undefined;
  /** The name of the value. */
  label: string;
  /** Its place, as the server writes it, for `GoTo` to take there: `limits.max_depth`. The Tab key does not stop at it. */
  path?: string | undefined;
  /** `null` is that there is none, and is said so. */
  value: ReactNode;
}

export interface KeyValueListProps {
  items: readonly KeyValue[];
  /** Each value goes under its label: for the narrow column of a Split. */
  aside?: boolean | undefined;
}

/** One thing, and its values with their names. Several things of the same kind are a Table. */
export function KeyValueList({ items, aside = false }: KeyValueListProps) {
  return (
    <dl className={classes(styles.list, aside && styles.aside)}>
      {items.map(({ label, key = label, path, value }) => (
        <div
          key={key}
          className={styles.item}
          data-path={path}
          tabIndex={path === undefined ? undefined : -1}
        >
          <dt className={styles.label}>{label}</dt>
          {/* What it is worth may be of outside: it turns nothing of what is around. */}
          <dd dir="auto" className={styles.value}>
            {typeof value === "string" ? still(value) : (value ?? <Nothing />)}
          </dd>
        </div>
      ))}
    </dl>
  );
}
