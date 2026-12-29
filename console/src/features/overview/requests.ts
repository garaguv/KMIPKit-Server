import type { Schemas } from "#api";
import type { Bar, ChartPoint } from "#ui";

type Metrics = Schemas["Metrics"];

const samplesOf = ({ items }: Metrics, name: string) => {
  const metric = items.find((it) => it.name === name);
  return metric === undefined || metric.type === "histogram" ? [] : metric.samples;
};

const total = (samples: readonly { value: number }[]) =>
  samples.reduce((sum, { value }) => sum + value, 0);

/** The number that a metric has now. `undefined`: it has no value, as those of a catalogue that does not answer. */
export function numberOf(metrics: Metrics, name: string): number | undefined {
  const samples = samplesOf(metrics, name);
  return samples.length === 0 ? undefined : total(samples);
}

/** What was asked of the server since it started: how much, how much of it was refused or failed, and of each operation. */
export function requestsOf(metrics: Metrics): { all: number; wrong: number; bars: Bar[] } {
  const samples = samplesOf(metrics, "kmipkit_requests_total");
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

/** What this screen remembers of an answer: the server keeps no history. */
export interface Seen {
  at: string;
  node: string;
  all: number;
}

/** An hour, every 15 seconds. */
const most = 240;

/** With one answer more. A node that starts again counts from zero, and so does its history. */
export const remember = (history: readonly Seen[], metrics: Metrics): Seen[] =>
  [
    ...history.filter(({ node }) => node === metrics.node.id),
    { at: metrics.at, node: metrics.node.id, all: requestsOf(metrics).all },
  ].slice(-most);

/** How many there were in a minute, between each answer and the one before. */
export const perMinute = (history: readonly Seen[]): ChartPoint[] =>
  history.flatMap(({ at, all }, index) => {
    const before = history[index - 1];
    if (before === undefined) return [];
    const minutes = (Date.parse(at) - Date.parse(before.at)) / 60_000;
    return minutes > 0 ? { at, value: Math.round((all - before.all) / minutes) } : [];
  });
