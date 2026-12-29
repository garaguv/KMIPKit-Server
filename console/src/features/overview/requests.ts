import type { Schemas } from "#api";
import { total } from "#lib/metrics";
import type { Bar } from "#ui";

type Metrics = Schemas["Metrics"];

/** What was asked of the server since it started: how much, how much of it was refused or failed, and of each operation. */
export function requestsOf({ items }: Metrics): { all: number; wrong: number; bars: Bar[] } {
  const metric = items.find((it) => it.name === "kmipkit_requests_total");
  const samples = metric === undefined || metric.type === "histogram" ? [] : metric.samples;
  const by = new Map<string, number>();
  for (const { labels, value } of samples) {
    const name = labels.operation ?? "";
    by.set(name, (by.get(name) ?? 0) + value);
  }
  return {
    all: total(samples),
    wrong: total(samples.filter(({ labels }) => labels.result !== "success")),
    bars: Array.from(by, ([label, value]) => ({ label, value })).sort(
      (one, other) => other.value - one.value,
    ),
  };
}
