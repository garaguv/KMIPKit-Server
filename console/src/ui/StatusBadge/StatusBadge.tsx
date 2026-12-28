import { classes } from "../classes";
import { Icon } from "../Icon/Icon";
import { stateIcons } from "../states";
import type { StateTone } from "../vocabulary";
import styles from "./StatusBadge.module.css";

export interface StatusBadgeProps {
  /** How it is, in a word or two: "Active", "Not serving". */
  label: string;
  tone: StateTone;
}

/** How something is: an icon, a word and a colour, always the three. */
export function StatusBadge({ label, tone }: StatusBadgeProps) {
  return (
    <span className={classes(styles.badge, styles[tone])}>
      <Icon name={stateIcons[tone]} />
      {label}
    </span>
  );
}
