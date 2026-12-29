import { useState } from "react";

import { useMetrics } from "#api";
import { useFormats, useNamed } from "#i18n";
import { BarList, DataView, LineChart, Link, Section, StatList, Text } from "#ui";

import { numberOf, perMinute, remember, requestsOf, type Seen } from "./requests";
import { useTexts } from "./texts";

/** How many operations have their own bar. The others go together. */
const most = 8;

/** The age from which docs/metrics.md has an alarm for what is open in the journal, in seconds. */
const tooLong = 900;

/** How much the server is used. The metrics leave no line in the audit trail, and come by themselves. */
export function Numbers() {
  const t = useTexts();
  const named = useNamed();
  const { number, duration } = useFormats();
  const metrics = useMetrics();
  const { data, isFetchedAfterMount } = metrics;
  const [history, setHistory] = useState<readonly Seen[]>([]);
  if (isFetchedAfterMount && data !== undefined && data.at !== history.at(-1)?.at) {
    setHistory(remember(history, data));
  }
  const points = perMinute(history);
  return (
    <Section title={t.use.title} actions={<Link to="/metrics">{t.use.metrics}</Link>}>
      <DataView answer={metrics} what={t.use.what} empty="never">
        {(now) => {
          const { all, wrong, bars } = requestsOf(now);
          const known = (value: number | undefined, write = number) =>
            value === undefined ? t.use.unknown : write(value);
          const limit = numberOf(now, "kmipkit_connections_limit");
          const open = numberOf(now, "kmipkit_journal_open");
          const oldest = numberOf(now, "kmipkit_journal_oldest_seconds");
          const others = bars.slice(most).reduce((sum, { value }) => sum + value, 0);
          return (
            <>
              <StatList
                items={[
                  {
                    label: t.use.requests,
                    value: number(all),
                    hint: t.use.wrong(wrong),
                    lead: true,
                  },
                  {
                    label: t.use.objects,
                    value: known(numberOf(now, "kmipkit_comparison_objects")),
                    hint: t.use.objectsHint,
                  },
                  {
                    label: t.use.connections,
                    value: known(numberOf(now, "kmipkit_connections_open")),
                    hint: limit === undefined ? undefined : t.use.atMost(limit),
                  },
                  {
                    label: t.use.oldest,
                    value: (
                      <Link to="/journal">{open === 0 ? t.use.none : known(oldest, duration)}</Link>
                    ),
                    hint: t.use.oldestHint,
                    tone: oldest !== undefined && oldest > tooLong ? "warning" : undefined,
                  },
                ]}
              />
              {bars.length === 0 ? (
                <Text>{t.use.nothing}</Text>
              ) : (
                <Section title={t.use.byOperation} level={3}>
                  <BarList
                    label={t.use.byOperation}
                    items={[
                      ...bars.slice(0, most).map(({ label, value }) => ({
                        label: named("metric", `kmipkit_requests_total{operation=${label}}`, label),
                        value,
                      })),
                      ...(others > 0 ? [{ label: t.use.others, value: others }] : []),
                    ]}
                  />
                </Section>
              )}
              {/* A line needs two of them, which takes the third answer. */}
              {points.length > 1 && <LineChart label={t.use.perMinute} points={points} />}
            </>
          );
        }}
      </DataView>
    </Section>
  );
}
