import { still } from "#lib/visible";

import { classes } from "../classes";
import styles from "./Badge.module.css";

export interface BadgeProps {
  label: string;
  tone?: "neutral" | "accent" | undefined;
}

/** A word that says what kind of thing something is: a version, a type. A state is a StatusBadge. */
export function Badge({ label, tone = "neutral" }: BadgeProps) {
  return <span className={classes(styles.badge, styles[tone])}>{still(label)}</span>;
}
