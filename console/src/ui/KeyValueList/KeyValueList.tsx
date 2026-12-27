import type { ReactNode } from "react";

import styles from "./KeyValueList.module.css";

export interface KeyValue {
  /** The name of the value. No two of a list are the same. */
  label: string;
  value: ReactNode;
}

export interface KeyValueListProps {
  items: readonly KeyValue[];
}

/** One thing, and its values with their names. Several things of the same kind are a Table. */
export function KeyValueList({ items }: KeyValueListProps) {
  return (
    <dl className={styles.list}>
      {items.map(({ label, value }) => (
        <div key={label} className={styles.item}>
          <dt className={styles.label}>{label}</dt>
          <dd className={styles.value}>{value}</dd>
        </div>
      ))}
    </dl>
  );
}
