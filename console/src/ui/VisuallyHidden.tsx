import type { ReactNode } from "react";

import styles from "./VisuallyHidden.module.css";

/** A text that a screen reader says and the eye does not see. Only for the components of ui/. */
export function VisuallyHidden({ children }: { children: ReactNode }) {
  return <span className={styles.hidden}>{children}</span>;
}
