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
  return (
    <LineChart
      size="large"
      label={t.perMinute(named("metric", requests, metric.help))}
      points={lineOf(history, metric)}
      format={(value) => number(Math.round(value * 10) / 10)}
      waiting={t.soon(nowOf(now, requests) ?? 0)}
    />
  );
}
