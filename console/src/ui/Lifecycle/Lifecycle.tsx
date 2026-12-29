import { classes } from "../classes";
import { Icon } from "../Icon/Icon";
import { Moment } from "../Moment/Moment";
import { stateIcons } from "../states";
import { useTexts } from "../texts";
import type { StateTone } from "../vocabulary";
import styles from "./Lifecycle.module.css";

export interface LifecycleStep {
  /** What happens in it, or what it is from then on. No two of a life are the same. */
  label: string;
  /** When: it was, or it will be if somebody set its date. Without it no date is known. */
  at?: string | null | undefined;
  /** Other dates that come while it is in this one: "Decrypts from". */
  dates?: readonly { label: string; at: string }[] | undefined;
  /** If it is good or bad news, when it is the one of now. */
  tone?: Exclude<StateTone, "neutral"> | undefined;
}

export interface LifecycleProps {
  /** Of what it is the life: "The life of payroll 2026". */
  label: string;
  /** From the first to the last. */
  items: readonly LifecycleStep[];
  /** Which one is now, counted from 0: those before it are over, and those after it are still to come. */
  now: number;
}

/** The life of one thing: its steps on a rail, with their dates and where it is now. It does not know what the steps are. */
export function Lifecycle({ label, items, now }: LifecycleProps) {
  const t = useTexts();
  return (
    <ol aria-label={label} className={styles.rail}>
      {items.map(({ label: step, at, dates = [], tone }, index) => (
        <li
          key={step}
          aria-current={index === now ? "step" : undefined}
          className={classes(
            styles.step,
            index < now && styles.over,
            index === now && styles.now,
            index === now && tone !== undefined && styles[tone],
          )}
        >
          <span className={styles.point}>
            {index === now && tone !== undefined && (
              <Icon name={stateIcons[tone]} label={t.states[tone]} />
            )}
          </span>
          <span className={styles.label}>{step}</span>
          {typeof at === "string" && (
            <span className={styles.when}>
              <Moment at={at} />
            </span>
          )}
          {dates.map(({ label: what, at: when }) => (
            <span key={what} className={styles.when}>
              <span className={styles.what}>{what}</span>
              <Moment at={when} />
            </span>
          ))}
        </li>
      ))}
    </ol>
  );
}
