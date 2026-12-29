import type { ReactNode } from "react";

import { classes } from "../classes";
import gaps from "../gap.module.css";
import type { Gap } from "../vocabulary";
import styles from "./Stack.module.css";

export interface StackProps {
  /** The space between one thing and the next. */
  gap?: Gap | undefined;
  /** A line between one thing and the next, in the middle of the space: for things of the same kind that are long. */
  divided?: boolean | undefined;
  children: ReactNode;
}

/** Puts things one under another. */
export function Stack({ gap = "large", divided = false, children }: StackProps) {
  return (
    <div className={classes(styles.stack, gaps[gap], divided && styles.divided)}>{children}</div>
  );
}
