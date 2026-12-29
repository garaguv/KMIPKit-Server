import type { ReactNode } from "react";

import { classes } from "../classes";
import styles from "./Split.module.css";

export interface SplitProps {
  /** What one looks at now and then: a `KeyValueList` with `aside`, most often. Where there is no room it goes under the rest. With none there is one column. */
  aside?: ReactNode;
  /** Where there is no room for two columns the aside goes before the rest, and not under it: for what one has to see. */
  asideFirst?: boolean | undefined;
  /** The aside stays in sight while the rest goes by: for what changes with what is chosen there. */
  follows?: boolean | undefined;
  /** What one works with. */
  children: ReactNode;
  /**
   * What comes next, however long: under `children`, and with the aside beside it too. Put after the Split it would begin
   * under the aside, and leave a hole when that is the longer one. In a narrow window it is the last.
   */
  after?: ReactNode;
}

/** A page, or a part of it, in two columns: what one works with, and beside it the facts of the thing. */
export function Split({ aside, asideFirst = false, follows = false, children, after }: SplitProps) {
  const beside = aside !== undefined && (
    <div key="aside" className={classes(styles.aside, follows && styles.follows)}>
      {aside}
    </div>
  );
  return (
    <div className={styles.around}>
      <div
        className={classes(
          styles.split,
          aside !== undefined && styles.two,
          after !== undefined && styles.long,
        )}
      >
        {/* The keyboard and a screen reader go through them in the order that a narrow window shows. */}
        {asideFirst && beside}
        <div className={styles.main}>{children}</div>
        {!asideFirst && beside}
        {after !== undefined && <div className={styles.after}>{after}</div>}
      </div>
    </div>
  );
}
