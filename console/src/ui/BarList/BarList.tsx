import { useFormats } from "#i18n";

import type { ConsolePath } from "#lib/path";

import { classes } from "../classes";
import { Link } from "../Link/Link";
import styles from "./BarList.module.css";

export interface Bar {
  /** No two of a list are the same. */
  label: string;
  /** The same in a few letters, for under a bar that stands: "≤ 2.5 ms". */
  short?: string | undefined;
  /** It is not negative. */
  value: number;
  /** Where the things that are counted are: its label is the link. */
  to?: ConsolePath | undefined;
}

export interface BarListProps {
  /** What is counted, and by what: "Requests by operation". */
  label: string;
  items: readonly Bar[];
  /** How a number is written, if it is not a count: `duration` of useFormats(). */
  format?: ((value: number) => string) | undefined;
  /** The bars stand one beside another, for the shape of all to be seen: a distribution. In a narrow place they lie. */
  upright?: boolean | undefined;
}

/** How many of each kind, each with a bar as long as its number: the longest is the whole width. */
export function BarList({ label, items, format, upright = false }: BarListProps) {
  const { number } = useFormats();
  const write = format ?? number;
  const longest = Math.max(...items.map(({ value }) => value), 0);
  const list = (
    <ul aria-label={label} className={classes(styles.list, upright && styles.upright)}>
      {items.map((item) => {
        const part = longest === 0 ? 0 : (item.value / longest) * 100;
        return (
          <li key={item.label} className={styles.item}>
            <span className={styles.label}>
              {item.to === undefined ? item.label : <Link to={item.to}>{item.label}</Link>}
            </span>
            {upright && (
              <span aria-hidden className={styles.short}>
                {item.short ?? item.label}
              </span>
            )}
            <svg aria-hidden className={styles.bar}>
              <rect
                width={`${part}%`}
                height="100%"
                className={classes(styles.value, styles.lies)}
              />
              {upright && (
                <rect
                  y={`${100 - part}%`}
                  width="100%"
                  height={`${part}%`}
                  className={classes(styles.value, styles.stands)}
                />
              )}
            </svg>
            <span className={styles.number}>{write(item.value)}</span>
          </li>
        );
      })}
    </ul>
  );
  return upright ? <div className={styles.around}>{list}</div> : list;
}
