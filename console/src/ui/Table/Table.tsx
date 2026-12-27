import { type ReactNode, useId } from "react";

import { classes } from "../classes";
import { VisuallyHidden } from "../VisuallyHidden";
import styles from "./Table.module.css";

export interface TableColumn<Row> {
  /** One word for the code: it is not shown. */
  key: string;
  /** The title of the column. */
  label: string;
  /** `end` for numbers, so that their digits are one under another. */
  align?: "start" | "end" | undefined;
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
}

/** Rows of the same kind of thing. When it does not fit, it scrolls by itself and not the page. */
export function Table<Row>({
  caption,
  captionHidden = false,
  columns,
  rows,
  rowKey,
}: TableProps<Row>) {
  const id = useId();
  return (
    // It scrolls, so the keyboard has to reach it.
    <div role="region" aria-labelledby={id} tabIndex={0} className={styles.frame}>
      <table className={styles.table}>
        <caption id={id} className={captionHidden ? undefined : styles.caption}>
          {captionHidden ? <VisuallyHidden>{caption}</VisuallyHidden> : caption}
        </caption>
        <thead>
          <tr>
            {columns.map(({ key, label, align = "start" }) => (
              <th key={key} scope="col" className={classes(styles.head, styles[align])}>
                {label}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((row) => (
            <tr key={rowKey(row)} className={styles.row}>
              {columns.map(({ key, align = "start", cell }, index) =>
                index === 0 ? (
                  <th key={key} scope="row" className={classes(styles.cell, styles[align])}>
                    {cell(row)}
                  </th>
                ) : (
                  <td key={key} className={classes(styles.cell, styles[align])}>
                    {cell(row)}
                  </td>
                ),
              )}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
