import { useState } from "react";

import { useMetrics } from "#api";
import { DataView, Inline, Moment, PageHeader, Section, Stack, Text } from "#ui";

import { Alarms } from "./Alarms";
import { Group } from "./Group";
import { remember, type Seen } from "./history";
import { useTexts } from "./texts";

/** The parts of the screen, which are those of docs/metrics.md, and whose metrics each has. The last has the rest. */
const groups = {
  requests: /^kmipkit_request/,
  connections: /^kmipkit_connection/,
  backend: /^kmipkit_(plugin|backend)_/,
  catalogue: /^kmipkit_(catalogue|journal|audit)_/,
  comparison: /^kmipkit_comparison_/,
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
          <Stack>
            <Stack gap="tiny">
              <Inline gap="tiny">
                <Text inline>{t.since}</Text>
                <Moment at={now.node.started_at} />
              </Inline>
              <Text muted>{t.kept}</Text>
            </Stack>
            <Section title={t.alarms.title} description={t.alarms.description}>
              <Alarms now={now} history={history} />
            </Section>
            {names.map((name) => (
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
