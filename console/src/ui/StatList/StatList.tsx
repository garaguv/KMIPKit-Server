import type { ReactNode } from "react";

import { classes } from "../classes";
import { Icon } from "../Icon/Icon";
import { stateIcons } from "../states";
import { useTexts } from "../texts";
import type { StateTone } from "../vocabulary";
import styles from "./StatList.module.css";

export interface Stat {
  /** What is counted. No two of a list are the same. */
  label: string;
  /** The number, as the language writes it, or a Link with it to what it counts. */
  value: ReactNode;
  /** What it is compared with, or since when: "of 64 at once". */
  hint?: string | undefined;
  /** What the number means, if it is good or bad news. */
  tone?: Exclude<StateTone, "neutral"> | undefined;
  /** The one for which the screen is opened: it is large, and the others are quiet. One in each list, the first. */
  lead?: boolean | undefined;
}

export interface StatListProps {
  items: readonly Stat[];
  /** With no box, for one that is inside of a Card. */
  plain?: boolean | undefined;
}

/** A few numbers that matter, large and side by side. The rest are a KeyValueList or a Table. */
export function StatList({ items, plain = false }: StatListProps) {
  const t = useTexts();
  return (
    <dl className={classes(styles.list, plain && styles.plain)}>
      {items.map(({ label, value, hint, tone, lead = false }) => (
        <div key={label} className={classes(styles.stat, lead && styles.lead)}>
          <dt className={styles.label}>{label}</dt>
          <dd className={styles.value}>
            {tone !== undefined && (
              <span className={classes(styles.icon, styles[tone])}>
                <Icon name={stateIcons[tone]} label={t.states[tone]} />
              </span>
            )}
            {value}
          </dd>
          {hint !== undefined && <dd className={styles.hint}>{hint}</dd>}
        </div>
      ))}
    </dl>
  );
}
