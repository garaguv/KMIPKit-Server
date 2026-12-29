import type { ReactNode } from "react";

import { classes } from "../classes";
import styles from "./Split.module.css";

export interface SplitProps {
  /** What one looks at now and then: a `KeyValueList` with `aside`, most often. Where there is no room it goes under the rest. */
  aside: ReactNode;
  /** The aside stays in sight while the rest goes by: for what changes with what is chosen there. */
  follows?: boolean | undefined;
  /** What one works with. */
  children: ReactNode;
}

/** A page, or a part of it, in two columns: what one works with, and beside it the facts of the thing. */
export function Split({ aside, follows = false, children }: SplitProps) {
  return (
    <div className={styles.around}>
      <div className={styles.split}>
        <div className={styles.main}>{children}</div>
        <div className={classes(styles.aside, follows && styles.follows)}>{aside}</div>
      </div>
    </div>
  );
}
