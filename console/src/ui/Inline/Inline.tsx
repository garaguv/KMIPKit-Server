import type { ReactNode } from "react";

import { classes } from "../classes";
import gaps from "../gap.module.css";
import type { Gap } from "../vocabulary";
import styles from "./Inline.module.css";

export interface InlineProps {
  /** The space between one thing and the next. */
  gap?: Gap | undefined;
  /** Where things of different heights are put. */
  align?: "start" | "center" | "end" | undefined;
  /** Where the space that is left goes: after everything, or between the first and the last. */
  justify?: "start" | "between" | undefined;
  children: ReactNode;
}

/** Puts things one beside another, and in more lines when they do not fit. */
export function Inline({
  gap = "small",
  align = "center",
  justify = "start",
  children,
}: InlineProps) {
  return (
    <div
      className={classes(
        styles.inline,
        gaps[gap],
        styles[align],
        justify === "between" && styles.between,
      )}
    >
      {children}
    </div>
  );
}
