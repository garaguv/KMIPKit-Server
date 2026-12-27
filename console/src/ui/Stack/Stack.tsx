import type { ReactNode } from "react";

import { classes } from "../classes";
import gaps from "../gap.module.css";
import type { Gap } from "../vocabulary";
import styles from "./Stack.module.css";

export interface StackProps {
  /** The space between one thing and the next. */
  gap?: Gap | undefined;
  children: ReactNode;
}

/** Puts things one under another. */
export function Stack({ gap = "large", children }: StackProps) {
  return <div className={classes(styles.stack, gaps[gap])}>{children}</div>;
}
