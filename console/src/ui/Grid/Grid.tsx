import type { ReactNode } from "react";

import { classes } from "../classes";
import gaps from "../gap.module.css";
import type { Gap } from "../vocabulary";
import styles from "./Grid.module.css";

export interface GridProps {
  /** The space between one thing and the next, in both directions. */
  gap?: Gap | undefined;
  /** How wide a column is at least: `large` for what has long labels, as a BarList. */
  size?: "medium" | "large" | undefined;
  children: ReactNode;
}

/** Puts things in as many columns of the same width as fit: one on a phone. */
export function Grid({ gap = "large", size = "medium", children }: GridProps) {
  return (
    <div className={classes(styles.grid, size === "large" && styles.large, gaps[gap])}>
      {children}
    </div>
  );
}
