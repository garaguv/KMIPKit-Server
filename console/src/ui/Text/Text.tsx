import type { ReactNode } from "react";

import { still } from "#lib/visible";

import { classes } from "../classes";
import styles from "./Text.module.css";

export interface TextProps {
  size?: "small" | "medium" | "large" | undefined;
  /** Less seen than the text beside it: a unit, a date, an explanation. */
  muted?: boolean | undefined;
  strong?: boolean | undefined;
  /** Inside another text or beside another thing, and not a paragraph. */
  inline?: boolean | undefined;
  /** The server says it, and not the page: it is in English, and a screen reader reads it as such. */
  fromServer?: boolean | undefined;
  children: ReactNode;
}

/** A paragraph, or a piece of one with `inline`. It has no tone: a state is a StatusBadge or an Alert. */
export function Text({
  size = "medium",
  muted = false,
  strong = false,
  inline = false,
  fromServer = false,
  children,
}: TextProps) {
  const Tag = inline ? "span" : "p";
  return (
    <Tag
      lang={fromServer ? "en" : undefined}
      className={classes(
        styles.text,
        styles[size],
        muted && styles.muted,
        strong && styles.strong,
        !inline && styles.paragraph,
      )}
    >
      {typeof children === "string" ? still(children) : children}
    </Tag>
  );
}
