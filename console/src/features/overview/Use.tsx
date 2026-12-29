import { useState } from "react";

import { type Schemas, useSummary } from "#api";
import { useFormats, useNamed } from "#i18n";
import {
  BarList,
  Card,
  DataView,
  Inline,
  LineChart,
  Link,
  Moment,
  Section,
  Select,
  Split,
  Stack,
  StatList,
  Table,
  Text,
} from "#ui";

import { useTexts } from "./texts";

type Summary = Schemas["Summary"];
type Requests = Summary["requests"];

/** How many operations are said. The metrics have them all. */
const most = 8;

/** The states in the order of the life of a key (KMIP 3.0, table 604). One that is not here goes after. */
const life = [
  "PreActive",
  "Active",
  "Deactivated",
  "Compromised",
  "Destroyed",
  "DestroyedCompromised",
];

/** How much this node is asked for, how it goes, and what it keeps. */
export function Use() {
  const t = useTexts();
  const summary = useSummary();
  const { data } = summary;
  return (
    <Section
      title={t.use.title}
      description={data && t.use.since(data.requests.seconds, data.node.id)}
      actions={<Link to="/metrics">{t.use.metrics}</Link>}
    >
      <DataView answer={summary} what={t.use.what} empty="never">
        {(now) => (
          <Split
            aside={
              <>
                <Objects objects={now.objects} />
                {now.requests.failures.length > 0 && <Failures {...now.requests} />}
              </>
            }
          >
            <Stack gap="huge">
              <Numbers {...now} />
              <Line requests={now.requests} />
              <Operations {...now.requests} />
            </Stack>
          </Split>
        )}
      </DataView>
    </Section>
  );
}

/** What nobody has to look for: how much now, whether it fails, how long it takes and whether there is room. */
function Numbers({ requests, connections }: Summary) {
  const t = useTexts();
  const { number, percent, brief } = useFormats();
  const nearlyAll = useNearlyAll();
  const { all, per_second } = requests;
  const failed = all.count === 0 ? 0 : all.failed / all.count;
  const full = connections.most === 0 ? 0 : connections.open / connections.most;
  return (
    <StatList
      items={[
        {
          label: t.use.now,
          value: number(rounded(per_second.now)),
          hint: t.use.peak(rounded(per_second.most)),
          lead: true,
        },
        {
          label: t.use.failed,
          // Some that are very few are not none.
          value: failed > 0 && failed < 0.01 ? t.use.lessThanOne : percent(failed),
          hint: t.use.failedOf(all.failed, all.count),
        },
        {
          label: t.use.nearlyAll,
          value: nearlyAll(all),
          hint: all.mean_seconds === null ? undefined : t.use.meanOf(brief(all.mean_seconds)),
        },
        {
          label: t.use.connections,
          value: number(connections.open),
          hint: t.use.atMost(connections.most),
          tone: full >= 0.9 ? "danger" : full >= 0.8 ? "warning" : undefined,
        },
      ]}
    />
  );
}

const rounded = (value: number) => Math.round(value * 10) / 10;

/** In how long nearly all of some work ended: a bound, or that there was none. */
function useNearlyAll() {
  const t = useTexts();
  const { brief } = useFormats();
  return ({ count, p95_seconds }: Schemas["Work"]) => {
    if (count === 0) return t.use.none;
    return p95_seconds === null ? t.use.longer : t.use.upTo(brief(p95_seconds));
  };
}

/** The requests in a second, minute by minute, of all the operations or of one. */
function Line({ requests: { minutes, operations } }: { requests: Requests }) {
  const t = useTexts();
  const { number } = useFormats();
  const [of, setOf] = useState("");
  // The first seconds of a minute say little of it.
  const points = minutes
    .filter(({ seconds }) => seconds >= 10)
    .map(({ at, seconds, count, operations: each }) => ({
      at,
      value: (of === "" ? count : (each[of] ?? 0)) / seconds,
    }));
  return (
    <>
      {operations.length > 1 && (
        <Select
          label={t.use.of}
          value={of}
          onChange={setOf}
          options={[
            { value: "", label: t.use.all },
            ...operations.map(({ operation }) => ({ value: operation, label: operation })),
          ]}
        />
      )}
      <LineChart
        label={t.use.line}
        points={points}
        format={(value) => number(rounded(value))}
        waiting={t.use.soon}
      />
    </>
  );
}

function Operations({ operations }: Requests) {
  const t = useTexts();
  const { number, brief } = useFormats();
  const nearlyAll = useNearlyAll();
  const others = operations.length - most;
  return (
    <Card level={3} title={t.use.byOperation}>
      {operations.length === 0 ? (
        <Text>{t.use.nothing}</Text>
      ) : (
        <Table
          caption={t.use.byOperation}
          captionHidden
          columns={[
            { key: "operation", label: t.use.operation, cell: ({ operation }) => operation },
            {
              key: "count",
              label: t.use.requests,
              align: "end",
              cell: ({ work }) => number(work.count),
            },
            {
              key: "failed",
              label: t.use.failedShort,
              align: "end",
              cell: ({ work }) => number(work.failed),
            },
            {
              key: "mean",
              label: t.use.mean,
              align: "end",
              cell: ({ work }) =>
                work.mean_seconds === null ? t.unknown : brief(work.mean_seconds),
            },
            {
              key: "nearly",
              label: t.use.p95,
              align: "end",
              cell: ({ work }) => nearlyAll(work),
            },
          ]}
          rows={operations.slice(0, most)}
          rowKey={({ operation }) => operation}
        />
      )}
      {others > 0 && <Link to="/metrics">{t.use.others(others)}</Link>}
    </Card>
  );
}

/** Why some were refused or failed, by the Result Reason of KMIP. */
function Failures({ failures }: Requests) {
  const t = useTexts();
  const named = useNamed();
  const [first] = failures;
  return (
    <Card level={3} title={t.use.failures}>
      <BarList
        label={t.use.failures}
        items={failures.map(({ reason, count }) => ({ label: reason, value: count }))}
      />
      {first !== undefined && (
        <Text size="small" muted>
          {named("error", first.reason, first.reason)}
        </Text>
      )}
    </Card>
  );
}

function Objects({ objects }: Pick<Summary, "objects">) {
  const t = useTexts();
  const { number } = useFormats();
  const named = useNamed();
  const go = <Link to="/objects">{t.objects.see}</Link>;
  if (objects === null)
    return (
      <Card level={3} title={t.objects.title} actions={go}>
        <Text>{t.objects.notCounted}</Text>
      </Card>
    );
  const { items, total, counted_at } = objects;
  const types: Partial<Record<string, string>> = t.objects.types;
  const sums = (by: "object_type" | "state") => {
    const all = new Map<string, number>();
    for (const it of items) all.set(it[by], (all.get(it[by]) ?? 0) + it.count);
    return Array.from(all, ([name, value]) => ({
      name,
      value,
      to: `/objects?${by}=${encodeURIComponent(name)}` as const,
    }));
  };
  const place = ({ name }: { name: string }) => (life.includes(name) ? life.indexOf(name) : 9);
  return (
    <Card level={3} title={t.objects.title} actions={go}>
      <StatList plain items={[{ label: t.objects.total, value: number(total), lead: true }]} />
      {items.length > 0 && (
        <>
          <BarList
            label={t.objects.byType}
            items={sums("object_type")
              .sort((one, other) => other.value - one.value)
              .map(({ name, ...it }) => ({ ...it, label: types[name] ?? name }))}
          />
          <Text size="small" muted>
            {t.objects.byState}
          </Text>
          <BarList
            label={t.objects.byState}
            items={sums("state")
              .sort((one, other) => place(one) - place(other))
              .map(({ name, ...it }) => ({ ...it, label: named("state", name, name) }))}
          />
        </>
      )}
      <Inline gap="tiny">
        <Text size="small" muted inline>
          {t.objects.counted}
        </Text>
        <Moment at={counted_at} />
      </Inline>
    </Card>
  );
}
