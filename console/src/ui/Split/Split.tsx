import type { ReactNode } from "react";

import styles from "./Split.module.css";

export interface SplitProps {
  /** What one looks at now and then: a `KeyValueList` with `aside`, most often. Where there is no room it goes under the rest. */
  aside: ReactNode;
  /** What one works with. */
  children: ReactNode;
}

/** A page, or a part of it, in two columns: what one works with, and beside it the facts of the thing. */
export function Split({ aside, children }: SplitProps) {
  return (
    <div className={styles.around}>
      <div className={styles.split}>
        <div className={styles.main}>{children}</div>
        <div className={styles.aside}>{aside}</div>
      </div>
    </div>
  );
}
