/*
 * What the metrics of the server are, for the screens that draw them. The server keeps no history: each screen remembers
 * the answers that it saw.
 */

interface Sample {
  labels: Readonly<Record<string, string>>;
  value: number;
}
export interface PlainMetric {
  name: string;
  type: "counter" | "gauge";
  samples: readonly Sample[];
}
/** An answer, as the contract gives it. */
interface Answer {
  at: string;
  node: { id: string };
  items: readonly (PlainMetric | { name: string; type: "histogram" })[];
}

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

export const total = (samples: readonly Sample[]) =>
  samples.reduce((sum, { value }) => sum + value, 0);

/** What is remembered after one answer more. A node that starts again counts from zero, and so does its history. */
export function remember(history: readonly Seen[], { at, node, items }: Answer): Seen[] {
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
export function lineOf(
  history: readonly Seen[],
  { name, type }: PlainMetric,
): { at: string; value: number }[] {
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

/** The number that a metric has now, of all its samples or of some of them. `undefined`: it is not known. */
export function nowOf(
  { items }: Pick<Answer, "items">,
  name: string,
  which: (labels: Sample["labels"]) => boolean = () => true,
): number | undefined {
  const metric = items.find((it) => it.name === name);
  if (metric === undefined || metric.type === "histogram" || metric.samples.length === 0)
    return undefined;
  return total(metric.samples.filter(({ labels }) => which(labels)));
}
