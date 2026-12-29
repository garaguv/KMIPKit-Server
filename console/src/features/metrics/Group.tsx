import { useState } from "react";

import type { Schemas } from "#api";
import { useFormats, useNamed } from "#i18n";
import { BarList, Card, Grid, LineChart, Section, Select, Stack, Text } from "#ui";

import {
  type Histogram,
  lineOf,
  type Metrics,
  nowOf,
  type Plain,
  type Seen,
  tookOf,
} from "./history";
import { useTexts } from "./texts";

/** They have no line: their value is said beside another number, or in words by an alarm; the versions are always 1. */
const elsewhere = new Set([
  "kmipkit_backend_state",
  "kmipkit_build_info",
  "kmipkit_connections_limit",
  "kmipkit_plugin_calls_limit",
]);

const limits: Partial<Record<string, string>> = {
  kmipkit_connections_open: "kmipkit_connections_limit",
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
  const byLabel = lines.filter(({ samples }) =>
    samples.some(({ labels }) => Object.keys(labels).length > 0),
  );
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

const isDrawn = ({ name }: Plain) => !elsewhere.has(name);

function Line({ metric, now, history }: { metric: Plain } & Pick<GroupProps, "now" | "history">) {
  const t = useTexts();
  const named = useNamed();
  const { number, duration } = useFormats();
  const { name, type, help } = metric;
  const title = named("metric", name, help);
  const limit = nowOf(now, limits[name] ?? "");
  const format = (value: number) => {
    if (flags.has(name)) return value > 0 ? t.yes : t.no;
    if (name.endsWith("_seconds")) return duration(value);
    return number(Math.round(value * 10) / 10);
  };
  const label = type === "counter" ? t.perMinute(title) : title;
  return (
    <LineChart
      label={limit === undefined ? label : t.atMost(label, limit)}
      points={lineOf(history, metric)}
      format={format}
    />
  );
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

function ByLabel({ metric: { name, type, help, samples } }: { metric: Plain }) {
  const t = useTexts();
  const named = useNamed();
  const labelled = useLabelled(name);
  const title = named("metric", name, help);
  const label = type === "counter" ? t.sinceItStarted(title) : title;
  return (
    <Card level={3} title={label}>
      <BarList
        label={label}
        items={samples
          .map(({ labels, value }) => ({ label: labelled(labels), value }))
          .sort((one, other) => other.value - one.value)}
      />
    </Card>
  );
}

function HowLong({ metric: { name, help, samples } }: { metric: Histogram }) {
  const t = useTexts();
  const named = useNamed();
  const labelled = useLabelled(name);
  const { duration } = useFormats();
  /** Of which: an operation, a function of the plugin. An empty text is all of them. */
  const [of, setOf] = useState("");
  const title = named("metric", name, help);
  const label = t.sinceItStarted(title);
  const each = samples.map((sample) => ({ sample, label: labelled(sample.labels) }));
  const { count, sum, bars } = tookOf(
    each.filter((it) => of === "" || it.label === of).map(({ sample }) => sample),
  );
  return (
    <Card level={3} title={label}>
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
          <Text>{t.took.average(count, sum / count)}</Text>
          <BarList
            label={label}
            items={bars.map((bar) => ({
              label:
                bar.upTo === null
                  ? t.took.longer(duration(bar.after))
                  : t.took.upTo(duration(bar.upTo)),
              value: bar.count,
            }))}
          />
        </>
      )}
    </Card>
  );
}
