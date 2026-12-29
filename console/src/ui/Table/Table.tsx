import { type ReactNode, useId } from "react";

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
  /** As long as its rows, and the page is what scrolls: for one thing whole, and not for a list that grows. */
  whole?: boolean | undefined;
  /** The screen of a row, if it has one. Its first cell, whole, is the link to it, so nothing in it is pressed by itself. */
  rowTo?: ((row: Row) => ConsolePath | undefined) | undefined;
  /** What can be done with a row, at its end: a CopyButton, a Menu, a small Button. */
  rowActions?: ((row: Row) => ReactNode) | undefined;
}

/**
 * Rows of the same kind of thing. When it does not fit, it scrolls by itself and not the page, and the titles of
 * the columns stay. In a narrow window it is still a table, with fewer columns, for its rows to be compared.
 */
export function Table<Row>({
  caption,
  captionHidden = false,
  columns,
  rows,
  rowKey,
  groupOf,
  whole = false,
  rowTo,
  rowActions,
}: TableProps<Row>) {
  const id = useId();
  const t = useTexts();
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
    // It scrolls, so the keyboard has to reach it.
    <div
      role="region"
      aria-labelledby={id}
      tabIndex={0}
      // The shell brings it back to where it was.
      data-scrolls
      className={classes(styles.frame, whole && styles.whole)}
    >
      <table className={styles.table}>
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
              <tr key={rowKey(row)} className={styles.row}>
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
