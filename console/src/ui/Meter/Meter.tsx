import type { ReactNode } from "react";

import { classes } from "../classes";
import { Icon } from "../Icon/Icon";
import { stateIcons } from "../states";
import { useTexts } from "../texts";
import styles from "./Meter.module.css";

export interface MeterProps {
  /** What it is that fills: "Memory". */
  label: string;
  /** How full it is, in words: "6 GB of 16.6 GB". */
  value: ReactNode;
  /** The same as a part of the whole, from 0 to 1. `undefined`: nobody knows it, and there is no bar. */
  part?: number | undefined;
  /** What goes with it: of whose memory that is. */
  hint?: string | undefined;
}

const toneOf = (part: number) => {
  if (part >= 0.9) return "danger";
  return part >= 0.8 ? "warning" : undefined;
};

/** How full something is that may be full. From 80 % on it is a warning, and from 90 % a danger. What only goes on is a Progress. */
export function Meter({ label, value, part, hint }: MeterProps) {
  const t = useTexts();
  const tone = part === undefined ? undefined : toneOf(part);
  return (
    <div className={classes(styles.meter, tone && styles[tone])}>
      <div className={styles.head}>
        <span className={styles.label}>{label}</span>
        <span className={styles.value}>
          {tone !== undefined && <Icon name={stateIcons[tone]} label={t.meter[tone]} />}
          {value}
        </span>
      </div>
      {part !== undefined && (
        <svg aria-hidden className={styles.bar}>
          <rect width={`${Math.min(1, part) * 100}%`} height="100%" className={styles.full} />
        </svg>
      )}
      {hint !== undefined && <span className={styles.hint}>{hint}</span>}
    </div>
  );
}
