import { useState } from "react";

import { useFormats } from "#i18n";

import { Table } from "../Table/Table";
import { Text } from "../Text/Text";
import { useTexts } from "../texts";
import styles from "./LineChart.module.css";

export interface ChartPoint {
  /** When, in RFC 3339: the `at` of the answer that the number came in. */
  at: string;
  /** It is not negative. */
  value: number;
}

export interface LineChartProps {
  /** What the number is: "Requests in a second". */
  label: string;
  /** From the oldest to the newest. */
  points: readonly ChartPoint[];
  /** How the number is written, if it is not a count: `duration` of useFormats(). */
  format?: ((value: number) => string) | undefined;
}

/**
 * One number over time, small. Its scale begins at 0. The values are a table under it, for whoever does not see
 * the line or wants the numbers. The page has only what it saw since it was opened: the server keeps no history.
 */
export function LineChart({ label, points, format }: LineChartProps) {
  const t = useTexts();
  const { number, dateTime } = useFormats();
  const [open, setOpen] = useState(false);
  const write = format ?? number;
  const [first, last] = [points[0], points.at(-1)];
  const top = Math.max(...points.map(({ value }) => value), 0);
  const [start, end] = [Date.parse(first?.at ?? ""), Date.parse(last?.at ?? "")];
  // The drawing has 100 by 100, and is stretched to its place.
  const x = ({ at }: ChartPoint) => ((Date.parse(at) - start) / (end - start)) * 100;
  const y = ({ value }: ChartPoint) => 100 - (top === 0 ? 0 : (value / top) * 100);

  return (
    <figure className={styles.chart}>
      <figcaption className={styles.head}>
        <span className={styles.label}>{label}</span>
        {last !== undefined && <span className={styles.last}>{write(last.value)}</span>}
      </figcaption>
      {first === undefined || last === undefined || !(end > start) ? (
        <Text size="small" muted>
          {t.lineChart.waiting}
        </Text>
      ) : (
        <>
          <div aria-hidden className={styles.plot}>
            <div className={styles.scale}>
              <span>{write(top)}</span>
              <span>{write(0)}</span>
            </div>
            <svg viewBox="0 0 100 100" preserveAspectRatio="none" className={styles.drawing}>
              <polygon
                points={[...points.map((it) => `${x(it)},${y(it)}`), "100,100", "0,100"].join(" ")}
                className={styles.area}
              />
              <path
                d={points.map((it, at) => `${at === 0 ? "M" : "L"}${x(it)} ${y(it)}`).join("")}
                className={styles.line}
              />
              {/* What the mouse finds: from each point to the next. */}
              {points.map((it, at) => (
                <rect
                  key={it.at}
                  x={x(it)}
                  width={Math.max(0, x(points[at + 1] ?? it) - x(it))}
                  height="100"
                  className={styles.found}
                >
                  <title>{`${dateTime(it.at)}: ${write(it.value)}`}</title>
                </rect>
              ))}
            </svg>
            <div className={styles.times}>
              <span>{dateTime(first.at)}</span>
              <span>{dateTime(last.at)}</span>
            </div>
          </div>
          <details
            onToggle={(event) => {
              setOpen(event.currentTarget.open);
            }}
          >
            <summary className={styles.values}>{t.lineChart.values}</summary>
            {open && (
              <Table
                caption={label}
                captionHidden
                columns={[
                  { key: "at", label: t.lineChart.when, cell: ({ at }) => dateTime(at) },
                  {
                    key: "value",
                    label: t.lineChart.value,
                    align: "end",
                    cell: ({ value }) => write(value),
                  },
                ]}
                rows={points.toReversed()}
                rowKey={({ at }) => at}
              />
            )}
          </details>
        </>
      )}
    </figure>
  );
}
