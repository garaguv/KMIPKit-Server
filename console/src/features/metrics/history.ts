import type { Schemas } from "#api";
import type { Seen } from "#lib/metrics";

export type Metrics = Schemas["Metrics"];
export type Plain = Schemas["PlainMetric"];
export type Histogram = Schemas["Histogram"];

/** How much a counter grew in the last seconds that are remembered. `undefined`: there is nothing to compare with yet. */
export function grown(history: readonly Seen[], name: string, seconds: number): number | undefined {
  const last = history.at(-1);
  if (last === undefined || history.length < 2) return undefined;
  const since = Date.parse(last.at) - seconds * 1000;
  const first = history.find(({ at }) => Date.parse(at) >= since);
  return (last.values[name] ?? 0) - (first?.values[name] ?? 0);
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
