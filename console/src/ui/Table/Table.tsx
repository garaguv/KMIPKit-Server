import { type ReactNode, useId, useLayoutEffect, useRef, useState } from "react";

import type { ConsolePath } from "#lib/path";

import { classes } from "../classes";
import { Link } from "../Link/Link";
import { Nothing } from "../Nothing";
import { useTexts } from "../texts";
import { VisuallyHidden } from "../VisuallyHidden";
import styles from "./Table.module.css";

export interface TableColumn<Row> {
  /** One word for the code: it is not shown. */
  key: string;
  /** The title of the column. */
  label: string;
  /** `end` for numbers, so that their digits are one under another. */
  align?: "start" | "end" | undefined;
  /** It is left out in a narrow window: what the screen of the row has too, or matters less. */
  hideNarrow?: boolean | undefined;
  /** What the row has in it. `null` is that there is none, and is said so. */
  cell: (row: Row) => ReactNode;
}

export interface TableProps<Row> {
  /** What the table has: "The objects this one is tied to". */
  caption: string;
  /** The caption is only said by a screen reader: for a table under a title that says the same. */
  captionHidden?: boolean | undefined;
  /** The first names the row: it is the header of each one. */
  columns: readonly TableColumn<Row>[];
  rows: readonly Row[];
  /** What tells one row from another: its identifier. */
  rowKey: (row: Row) => string;
  /** The title that a row goes under. Those of one title come together. */
  groupOf?: ((row: Row) => string) | undefined;
  /** The screen of a row, if it has one. Its first cell, whole, is the link to it, so nothing in it is pressed by itself. */
  rowTo?: ((row: Row) => ConsolePath | undefined) | undefined;
  /** For a list that is brought up to date by itself: what is seen of a row, to mark for a moment one that is new or another. */
  rowSays?: ((row: Row) => string) | undefined;
  /** What can be done with a row, at its end: a CopyButton, a Menu, a small Button. */
  rowActions?: ((row: Row) => ReactNode) | undefined;
}

/** Those that say another thing than before, and those that came. What is after all there was is only more of the list. */
function changedIn(
  before: readonly (readonly [string, string])[],
  now: readonly (readonly [string, string])[],
): Set<string> {
  const said = new Map(before);
  const last = now.findLastIndex(([key]) => said.has(key));
  return new Set(
    now.filter(([key, says], at) => at <= last && said.get(key) !== says).map(([key]) => key),
  );
}

/**
 * Rows of the same kind of thing. It is as long as they are, and what scrolls is the page, with the titles of the columns
 * in sight. In a narrow window it is still a table, with fewer columns, for its rows to be compared; if it is wider than its
 * place, it scrolls sideways by itself, and then its titles go with the rows.
 */
export function Table<Row>({
  caption,
  captionHidden = false,
  columns,
  rows,
  rowKey,
  groupOf,
  rowTo,
  rowSays,
  rowActions,
}: TableProps<Row>) {
  const says = rowSays && rows.map((row) => [rowKey(row), rowSays(row)] as const);
  const [seen, setSeen] = useState({ says, marked: new Set<string>() });
  if (JSON.stringify(says) !== JSON.stringify(seen.says))
    setSeen({ says, marked: changedIn(seen.says ?? says ?? [], says ?? []) });
  const id = useId();
  const t = useTexts();
  const frame = useRef<HTMLDivElement>(null);
  const table = useRef<HTMLTableElement>(null);
  const [isWide, setIsWide] = useState(false);
  // What scrolls sideways keeps its titles for itself, so the frame only does when it has to: no style sheet can ask it.
  useLayoutEffect(() => {
    const measure = () => {
      setIsWide((table.current?.offsetWidth ?? 0) > (frame.current?.clientWidth ?? 0));
    };
    const watcher = new ResizeObserver(measure);
    for (const it of [frame, table]) if (it.current !== null) watcher.observe(it.current);
    measure();
    return () => {
      watcher.disconnect();
    };
  }, []);
  const look = ({ align = "start", hideNarrow = false }: TableColumn<Row>) =>
    classes(styles[align], hideNarrow && styles.wide);
  const groups: { title: string | undefined; rows: Row[] }[] = [];
  for (const row of rows) {
    const title = groupOf?.(row);
    const last = groups.at(-1);
    if (last !== undefined && last.title === title) last.rows.push(row);
    else groups.push({ title, rows: [row] });
  }
  return (
    <div
      ref={frame}
      role="region"
      aria-labelledby={id}
      // If it scrolls, the keyboard has to reach it.
      tabIndex={isWide ? 0 : undefined}
      className={classes(styles.frame, isWide && styles.sideways)}
    >
      <table ref={table} className={styles.table}>
        <caption id={id} className={captionHidden ? undefined : styles.caption}>
          {captionHidden ? <VisuallyHidden>{caption}</VisuallyHidden> : caption}
        </caption>
        <thead>
          <tr>
            {columns.map((column) => (
              <th key={column.key} scope="col" className={classes(styles.head, look(column))}>
                {column.label}
              </th>
            ))}
            {rowActions !== undefined && (
              <th scope="col" className={styles.head}>
                <VisuallyHidden>{t.table.actions}</VisuallyHidden>
              </th>
            )}
          </tr>
        </thead>
        {groups.map(({ title, rows: inGroup }) => (
          <tbody key={title ?? ""}>
            {title !== undefined && (
              <tr>
                <th
                  scope="rowgroup"
                  colSpan={columns.length + (rowActions === undefined ? 0 : 1)}
                  className={styles.group}
                >
                  {title}
                </th>
              </tr>
            )}
            {inGroup.map((row) => (
              <tr
                key={rowKey(row)}
                className={classes(styles.row, seen.marked.has(rowKey(row)) && styles.marked)}
              >
                {columns.map((column, index) => {
                  const cell = column.cell(row) ?? <Nothing />;
                  const to = rowTo?.(row);
                  if (index > 0) {
                    return (
                      <td key={column.key} className={classes(styles.cell, look(column))}>
                        {cell}
                      </td>
                    );
                  }
                  return (
                    <th
                      key={column.key}
                      scope="row"
                      className={classes(styles.cell, look(column), to && styles.goes)}
                    >
                      {to === undefined ? cell : <Link to={to}>{cell}</Link>}
                    </th>
                  );
                })}
                {rowActions !== undefined && (
                  <td className={styles.cell}>
                    <div className={styles.actions}>{rowActions(row)}</div>
                  </td>
                )}
              </tr>
            ))}
          </tbody>
        ))}
      </table>
    </div>
  );
}
