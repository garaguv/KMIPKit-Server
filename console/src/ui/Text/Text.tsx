import type { ReactNode } from "react";

import { classes } from "../classes";
import styles from "./Text.module.css";

export interface TextProps {
  size?: "small" | "medium" | "large" | undefined;
  /** Less seen than the text beside it: a unit, a date, an explanation. */
  muted?: boolean | undefined;
  strong?: boolean | undefined;
  /** Inside another text or beside another thing, and not a paragraph. */
  inline?: boolean | undefined;
  children: ReactNode;
}

/** A paragraph, or a piece of one with `inline`. It has no tone: a state is a StatusBadge or an Alert. */
export function Text({
  size = "medium",
  muted = false,
  strong = false,
  inline = false,
  children,
}: TextProps) {
  const Tag = inline ? "span" : "p";
  return (
    <Tag
      className={classes(
        styles.text,
        styles[size],
        muted && styles.muted,
        strong && styles.strong,
        !inline && styles.paragraph,
      )}
    >
      {children}
    </Tag>
  );
}
