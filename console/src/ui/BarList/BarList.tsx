import { useFormats } from "#i18n";

import styles from "./BarList.module.css";

export interface Bar {
  /** No two of a list are the same. */
  label: string;
  /** It is not negative. */
  value: number;
}

export interface BarListProps {
  /** What is counted, and by what: "Requests by operation". */
  label: string;
  items: readonly Bar[];
  /** How a number is written, if it is not a count: `duration` of useFormats(). */
  format?: ((value: number) => string) | undefined;
}

/** How many of each kind, each with a bar as long as its number: the longest is the whole width. */
export function BarList({ label, items, format }: BarListProps) {
  const { number } = useFormats();
  const write = format ?? number;
  const longest = Math.max(...items.map(({ value }) => value), 0);
  return (
    <ul aria-label={label} className={styles.list}>
      {items.map((item) => (
        <li key={item.label} className={styles.item}>
          <span className={styles.label}>{item.label}</span>
          <svg aria-hidden className={styles.bar}>
            <rect
              width={`${longest === 0 ? 0 : (item.value / longest) * 100}%`}
              height="100%"
              className={styles.value}
            />
          </svg>
          <span className={styles.number}>{write(item.value)}</span>
        </li>
      ))}
    </ul>
  );
}
