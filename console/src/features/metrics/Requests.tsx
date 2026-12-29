import { useFormats, useNamed } from "#i18n";
import { lineOf, nowOf, type Seen } from "#lib/metrics";
import { LineChart } from "#ui";

import type { Metrics, Plain } from "./history";
import { useTexts } from "./texts";

export const requests = "kmipkit_requests_total";

interface RequestsProps {
  metric: Plain;
  now: Metrics;
  history: readonly Seen[];
}

/** The chart for which the screen is opened: how much this node is asked. */
export function Requests({ metric, now, history }: RequestsProps) {
  const t = useTexts();
  const named = useNamed();
  const { number } = useFormats();
  const points = lineOf(history, metric);
  return (
    <LineChart
      size="large"
      label={t.perMinute(named("metric", requests, metric.help))}
      points={points}
      format={(value) => number(Math.round(value * 10) / 10)}
      // Each point is what was done between two answers, and a line needs two: that is the third answer.
      waiting={t.soon(nowOf(now, requests) ?? 0, 2 - points.length)}
    />
  );
}
