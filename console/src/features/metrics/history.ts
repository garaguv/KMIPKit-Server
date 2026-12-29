import type { Schemas } from "#api";
import type { ChartPoint } from "#ui";

export type Metrics = Schemas["Metrics"];
export type Plain = Schemas["PlainMetric"];
export type Histogram = Schemas["Histogram"];

/** What this screen remembers of an answer: one number for each metric, whatever its labels are. */
export interface Seen {
  at: string;
  node: string;
  values: Readonly<Partial<Record<string, number>>>;
}

/** The connections refused for a reason of the alarm KmipConnectionsRefused of docs/metrics.md. */
export const refusedWithAlarm = "refused with alarm";
const hasAlarm = /limit$|^denied$|^system$/;

/** An hour, every 15 seconds. A line of more would draw nothing more. */
const most = 240;

const total = (samples: Plain["samples"]) => samples.reduce((sum, { value }) => sum + value, 0);

/** What is remembered after one answer more. A node that starts again counts from zero, and so does its history. */
export function remember(history: readonly Seen[], { at, node, items }: Metrics): Seen[] {
  const values: Record<string, number> = {};
  for (const metric of items) {
    if (metric.type === "histogram") continue;
    const { name, type, samples } = metric;
    // A counter has no sample until there is one of it. A gauge with none is not known.
    if (type === "counter" || samples.length > 0) values[name] = total(samples);
    if (name === "kmipkit_connections_refused_total") {
      values[refusedWithAlarm] = total(
        samples.filter(({ labels }) => hasAlarm.test(labels.reason ?? "")),
      );
    }
  }
  const ofThisRun = history.filter((it) => it.node === node.id);
  return [...ofThisRun, { at, node: node.id, values }].slice(-most);
}

/** What is drawn of a metric: a gauge as it was, and a counter, which only grows, as how much it grew in a minute. */
export function lineOf(history: readonly Seen[], { name, type }: Plain): ChartPoint[] {
  return history.flatMap(({ at, values }, index) => {
    const value = values[name];
    if (value === undefined) return [];
    if (type === "gauge") return { at, value };
    const before = history[index - 1];
    if (before === undefined) return [];
    const minutes = (Date.parse(at) - Date.parse(before.at)) / 60_000;
    return minutes > 0 ? { at, value: (value - (before.values[name] ?? 0)) / minutes } : [];
  });
}

/** How much a counter grew in the last seconds that are remembered. `undefined`: there is nothing to compare with yet. */
export function grown(history: readonly Seen[], name: string, seconds: number): number | undefined {
  const last = history.at(-1);
  if (last === undefined || history.length < 2) return undefined;
  const since = Date.parse(last.at) - seconds * 1000;
  const first = history.find(({ at }) => Date.parse(at) >= since);
  return (last.values[name] ?? 0) - (first?.values[name] ?? 0);
}

/** The number that a metric has now, of all its samples or of some of them. `undefined`: it is not known. */
export function nowOf(
  { items }: Metrics,
  name: string,
  which: (labels: Schemas["Labels"]) => boolean = () => true,
): number | undefined {
  const metric = items.find((it) => it.name === name);
  if (metric === undefined || metric.type === "histogram" || metric.samples.length === 0)
    return undefined;
  return total(metric.samples.filter(({ labels }) => which(labels)));
}

export interface Took {
  count: number;
  /** All together, in seconds. */
  sum: number;
  /** How many took longer than the bound before and no longer than this one, in seconds. `null` has no bound. */
  bars: { after: number; upTo: number | null; count: number }[];
}

/** How long some samples of a histogram took, together. The bars with nothing at the two ends are left out. */
export function tookOf(samples: Histogram["samples"]): Took {
  const bounds = samples[0]?.buckets.map(({ up_to }) => up_to) ?? [];
  const upTo = (bound: number | null) =>
    samples.reduce(
      (sum, { buckets }) => sum + (buckets.find((it) => it.up_to === bound)?.count ?? 0),
      0,
    );
  const bars = bounds.map((bound, index) => {
    const before = bounds[index - 1];
    return {
      after: before ?? 0,
      upTo: bound,
      // The contract counts in each bound those of the bounds before.
      count: upTo(bound) - (before === undefined ? 0 : upTo(before)),
    };
  });
  const some = ({ count }: { count: number }) => count > 0;
  return {
    count: samples.reduce((sum, it) => sum + it.count, 0),
    sum: samples.reduce((sum, it) => sum + it.sum, 0),
    bars: bars.slice(Math.max(0, bars.findIndex(some)), bars.findLastIndex(some) + 1),
  };
}

/**
 * In how long a part of them ended, as far as the bars say it: the bound of the bar where it falls. `null` is that it is
 * longer than the last bound there is, and `undefined` that there is none.
 */
export function within({ count, bars }: Took, part: number): number | null | undefined {
  let sum = 0;
  return bars.find((bar) => {
    sum += bar.count;
    return sum >= count * part;
  })?.upTo;
}
