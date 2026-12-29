import { useState } from "react";

import { useMetrics } from "#api";
import { remember, type Seen } from "#lib/metrics";
import { DataView, Grid, Inline, Moment, PageHeader, Section, Split, Stack, Text } from "#ui";

import { Alarms } from "./Alarms";
import { ByLabel, Group, hasLabels, HowLong, Line } from "./Group";
import type { Metrics } from "./history";
import { Requests, requests } from "./Requests";
import { useTexts } from "./texts";

/** The parts of the screen, which are those of docs/metrics.md, and whose metrics each has. The last has the rest. */
const groups = {
  requests: /^kmipkit_request/,
  connections: /^kmipkit_connection/,
  backend: /^kmipkit_(plugin|backend)_/,
  catalogue: /^kmipkit_(catalogue|journal|audit)_/,
  comparison: /^kmipkit_comparison_/,
  console: /^kmipkit_console_/,
  server: /^/,
};
const names = Object.keys(groups) as (keyof typeof groups)[];
const groupOf = (metric: string) => names.find((it) => groups[it].test(metric));

export function MetricsScreen() {
  const t = useTexts();
  const metrics = useMetrics();
  const { data, isFetchedAfterMount } = metrics;
  // The server keeps no history. This one is of this screen, and goes with it.
  const [history, setHistory] = useState<readonly Seen[]>([]);
  if (isFetchedAfterMount && data !== undefined && data.at !== history.at(-1)?.at) {
    setHistory(remember(history, data));
  }
  return (
    <>
      <PageHeader title={t.title} description={t.description} />
      <DataView
        answer={metrics}
        what={t.metrics}
        empty={{
          when: ({ items }) => items.length === 0,
          title: t.none.title,
          description: t.none.description,
        }}
      >
        {(now) => (
          <Stack gap="vast">
            <First now={now} history={history} />
            {names
              .filter((name) => name !== "requests")
              .map((name) => (
                <Group
                  key={name}
                  title={t.groups[name]}
                  metrics={now.items.filter((it) => groupOf(it.name) === name)}
                  now={now}
                  history={history}
                />
              ))}
          </Stack>
        )}
      </DataView>
    </>
  );
}

/** What one comes for: how much the node is asked and, beside it, what deserves an alarm; then how long it takes. */
function First({ now, history }: { now: Metrics; history: readonly Seen[] }) {
  const t = useTexts();
  const alarms = (
    <Section title={t.alarms.title} description={t.alarms.description}>
      <Alarms now={now} history={history} />
    </Section>
  );
  const metric = now.items.find((it) => it.name === requests);
  const rest = (
    <Grid size="large">
      {now.items
        .filter((it) => groupOf(it.name) === "requests")
        .map((metric) =>
          metric.type === "histogram" ? (
            <HowLong key={metric.name} level={2} metric={metric} />
          ) : hasLabels(metric) ? (
            <ByLabel key={metric.name} level={2} metric={metric} />
          ) : (
            metric.name !== requests && (
              <Line key={metric.name} metric={metric} now={now} history={history} />
            )
          ),
        )
        // How long they take goes first.
        .reverse()}
    </Grid>
  );
  if (metric === undefined || metric.type === "histogram")
    return (
      <>
        {alarms}
        {rest}
      </>
    );
  return (
    <Split asideFirst aside={alarms} after={rest}>
      <Section title={t.groups.requests} description={t.kept}>
        <Requests metric={metric} now={now} history={history} />
        <Inline gap="tiny">
          <Text size="small" muted inline>
            {t.since}
          </Text>
          <Moment at={now.node.started_at} />
        </Inline>
      </Section>
    </Split>
  );
}
