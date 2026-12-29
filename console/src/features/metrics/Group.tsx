import { useState } from "react";

import type { Schemas } from "#api";
import { useFormats, useNamed } from "#i18n";
import { lineOf, nowOf, type Seen } from "#lib/metrics";
import {
  BarList,
  Card,
  Disclosure,
  Grid,
  LineChart,
  Section,
  Select,
  Stack,
  StatList,
  Table,
  Text,
} from "#ui";

import { type Histogram, type Metrics, type Plain, tookOf, within } from "./history";
import { useTexts } from "./texts";

/** They have no line: their value is said beside another number, or in words by an alarm; the versions are always 1. */
const elsewhere = new Set([
  "kmipkit_backend_state",
  "kmipkit_build_info",
  "kmipkit_connections_limit",
  "kmipkit_console_connections_limit",
  "kmipkit_plugin_calls_limit",
]);

const limits: Partial<Record<string, string>> = {
  kmipkit_connections_open: "kmipkit_connections_limit",
  kmipkit_console_connections_open: "kmipkit_console_connections_limit",
  kmipkit_plugin_calls_running: "kmipkit_plugin_calls_limit",
};

/** Those that are 1 for yes and 0 for no. */
const flags = new Set([
  "kmipkit_audit_failing",
  "kmipkit_can_serve",
  "kmipkit_catalogue_up",
  "kmipkit_comparison_failing",
  "kmipkit_configuration_failing",
]);

export interface GroupProps {
  title: string;
  metrics: Metrics["items"];
  now: Metrics;
  history: readonly Seen[];
}

/** The metrics of one thing: a line for each number, and bars for what has labels and for how long things took. */
export function Group({ title, metrics, now, history }: GroupProps) {
  const lines = metrics.filter((it) => it.type !== "histogram").filter(isDrawn);
  const byLabel = lines.filter(hasLabels);
  const histograms = metrics.filter((it) => it.type === "histogram");
  if (metrics.length === 0) return null;
  return (
    <Section title={title}>
      <Stack>
        <Grid>
          {lines.map((metric) => (
            <Line key={metric.name} metric={metric} now={now} history={history} />
          ))}
        </Grid>
        {byLabel.length + histograms.length > 0 && (
          <Grid size="large">
            {byLabel.map((metric) => (
              <ByLabel key={metric.name} metric={metric} />
            ))}
            {histograms.map((metric) => (
              <HowLong key={metric.name} metric={metric} />
            ))}
          </Grid>
        )}
      </Stack>
    </Section>
  );
}

export const hasLabels = ({ samples }: Plain) =>
  samples.some(({ labels }) => Object.keys(labels).length > 0);

const isDrawn = ({ name }: Plain) => !elsewhere.has(name);

export function Line({
  metric,
  now,
  history,
}: { metric: Plain } & Pick<GroupProps, "now" | "history">) {
  const t = useTexts();
  const { number, duration } = useFormats();
  const { name, type, help } = metric;
  const title = useMetricName()({ name, help });
  const limit = nowOf(now, limits[name] ?? "");
  const format = (value: number) => {
    if (flags.has(name)) return value > 0 ? t.yes : t.no;
    if (name.endsWith("_seconds")) return duration(value);
    return number(Math.round(value * 10) / 10);
  };
  const label = type === "counter" ? t.perMinute(title) : title;
  return (
    <LineChart
      size="small"
      label={limit === undefined ? label : t.atMost(label, limit)}
      points={lineOf(history, metric)}
      format={format}
      waiting={type === "counter" ? t.soFar(nowOf(now, name) ?? 0) : undefined}
    />
  );
}

/** What a metric counts. One that the page does not know has its name too, whole: it is what is looked up. */
export function useMetricName() {
  const named = useNamed();
  return ({ name, help }: { name: string; help: string }) =>
    named("metric", name, help === "" ? name : `${help} (${name})`);
}

/** Says the labels of a sample: "Get", "Get · PermissionDenied". That it went well is not said. */
function useLabelled(metric: string) {
  const named = useNamed();
  return (labels: Schemas["Labels"]) =>
    Object.entries(labels)
      .filter(([, value]) => value !== "success")
      .map(([label, value]) => named("metric", `${metric}{${label}=${value}}`, value))
      .join(" · ");
}

/** `level` is that of its title: one more than that of what it is inside. */
interface OneProps<Metric> {
  metric: Metric;
  level?: 2 | 3;
}

export function ByLabel({ metric: { name, type, help, samples }, level = 3 }: OneProps<Plain>) {
  const t = useTexts();
  const labelled = useLabelled(name);
  const title = useMetricName()({ name, help });
  const label = type === "counter" ? t.sinceItStarted(title) : title;
  return (
    <Card level={level} title={label}>
      <BarList
        label={label}
        items={samples
          .map(({ labels, value }) => ({ label: labelled(labels), value }))
          .sort((one, other) => other.value - one.value)}
      />
    </Card>
  );
}

/** How long things took: in how long half of them ended and in how long nearly all, and the shape of the rest. */
export function HowLong({ metric: { name, help, samples }, level = 3 }: OneProps<Histogram>) {
  const t = useTexts();
  const labelled = useLabelled(name);
  const { brief, duration, number, percent } = useFormats();
  /** Of which: an operation, a function of the plugin. An empty text is all of them. */
  const [of, setOf] = useState("");
  const title = useMetricName()({ name, help });
  const label = t.sinceItStarted(title);
  const each = samples.map((sample) => ({ sample, label: labelled(sample.labels) }));
  const took = tookOf(
    each.filter((it) => of === "" || it.label === of).map(({ sample }) => sample),
  );
  const { count, sum, bars } = took;
  const ended = (part: number) => {
    const bound = within(took, part);
    // The last bar has no end: the bound is where it begins.
    return typeof bound === "number"
      ? t.took.upTo(duration(bound))
      : t.took.longer(duration(bars.at(-1)?.after ?? 0));
  };
  const rows = bars.map((bar, at) => ({
    label: bar.upTo === null ? t.took.longer(duration(bar.after)) : t.took.upTo(duration(bar.upTo)),
    short: bar.upTo === null ? `> ${brief(bar.after)}` : `≤ ${brief(bar.upTo)}`,
    value: bar.count,
    soFar: bars.slice(0, at + 1).reduce((all, it) => all + it.count, 0) / count,
  }));
  return (
    <Card level={level} title={label}>
      <Select
        label={t.took.of}
        value={of}
        onChange={setOf}
        options={[
          { value: "", label: t.took.all },
          ...each.map((it) => ({ value: it.label, label: it.label })),
        ]}
      />
      {count === 0 ? (
        <Text>{t.took.none}</Text>
      ) : (
        <>
          <StatList
            plain
            items={[
              { label: t.took.half, value: ended(0.5), lead: true },
              { label: t.took.nearly, value: ended(0.95) },
              { label: t.took.mean, value: duration(sum / count) },
              { label: t.took.times, value: number(count) },
            ]}
          />
          <BarList upright label={label} items={rows} />
          <Disclosure title={t.took.values}>
            <Table
              caption={label}
              captionHidden
              columns={[
                { key: "took", label: t.took.took, cell: (it) => it.label },
                {
                  key: "times",
                  label: t.took.times,
                  align: "end",
                  cell: ({ value }) => number(value),
                },
                {
                  key: "soFar",
                  label: t.took.soFar,
                  align: "end",
                  cell: ({ soFar }) => percent(soFar),
                },
              ]}
              rows={rows}
              rowKey={(it) => it.label}
            />
          </Disclosure>
        </>
      )}
    </Card>
  );
}
