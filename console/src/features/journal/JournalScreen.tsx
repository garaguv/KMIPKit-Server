import { useJournal, useMetrics, useStatus } from "#api";
import { useNamed } from "#i18n";
import {
  Alert,
  DataView,
  EventList,
  Link,
  ListFoot,
  PageHeader,
  Prose,
  RefreshButton,
  Section,
  Split,
  Stack,
  StatusBadge,
  Text,
} from "#ui";

import { EntryDetails } from "./EntryDetails";
import { useTexts } from "./texts";

/** The age from which docs/metrics.md has an alarm for what is open, in seconds. */
const tooLong = 900;

/** What changes in the backend and in the catalogue and is not finished. The server finishes it: here one only sees it. */
export function JournalScreen() {
  const t = useTexts();
  const named = useNamed();
  const journal = useJournal();
  return (
    <>
      <PageHeader
        title={t.title}
        description={t.description}
        actions={<RefreshButton answer={journal} />}
      />
      <Split
        aside={
          <Section title={t.how}>
            <Prose>{t.rule}</Prose>
            <Prose>{t.ended}</Prose>
          </Section>
        }
      >
        <Stopped />
        <DataView
          answer={journal}
          what={t.what}
          skeleton="table"
          empty={{
            when: ({ items, whole }) => whole && items.length === 0,
            title: t.none.title,
            description: t.none.description,
          }}
        >
          {({ items }) => (
            <Stack gap="huge">
              <HowLong />
              <Stack gap="medium">
                {items.length > 0 && (
                  <EventList
                    label={t.title}
                    items={items.map((entry) => ({
                      key: String(entry.id),
                      at: entry.opened_at,
                      title: named("journal", entry.kind, entry.kind),
                      about: entry.object,
                      status:
                        entry.attempts === 0 ? (
                          <StatusBadge tone="info" label={t.first} />
                        ) : (
                          <StatusBadge tone="warning" label={t.tried(entry.attempts)} />
                        ),
                      details: <EntryDetails entry={entry} />,
                    }))}
                  />
                )}
                <ListFoot {...journal.foot} />
              </Stack>
            </Stack>
          )}
        </DataView>
      </Split>
    </>
  );
}

/** What keeps the server from settling any of it, if something does. The status says it, and leaves no line in the trail. */
function useStopped() {
  const { data } = useStatus();
  if (data === undefined) return undefined;
  if (data.restored !== null) return { by: "restored", why: null } as const;
  const { state, why } = data.backend;
  return state === "down" || state === "settling" ? ({ by: state, why } as const) : undefined;
}

function Stopped() {
  const t = useTexts();
  const stopped = useStopped();
  if (stopped === undefined) return null;
  const { by, why } = stopped;
  const { title, what } = t.stopped[by];
  return (
    <Alert
      lead
      tone={by === "settling" ? "info" : "warning"}
      title={title}
      actions={
        by === "restored" ? (
          <Link to="/comparison">{t.comparison}</Link>
        ) : (
          <Link to="/backend">{t.backend}</Link>
        )
      }
    >
      <Stack gap="tiny">
        <Text>{what}</Text>
        {why !== null && <Text fromServer>{why}</Text>}
      </Stack>
    </Alert>
  );
}

/**
 * How much waits, for how long, and whether that is normal. The metrics say it, which count all of it by the clock of the
 * server and go on while the list is that of when it was asked for. If the server cannot settle it, why is said instead.
 */
function HowLong() {
  const t = useTexts();
  const { data } = useMetrics();
  const stopped = useStopped();
  const now = (name: string) => {
    const metric = data?.items.find((it) => it.name === name);
    return metric?.type === "gauge" ? metric.samples[0]?.value : undefined;
  };
  const open = now("kmipkit_journal_open");
  const oldest = now("kmipkit_journal_oldest_seconds");
  if (stopped !== undefined || open === undefined || oldest === undefined) return null;
  if (open === 0) {
    return (
      <Alert lead tone="info" title={t.settled.title}>
        <Text>{t.settled.what}</Text>
      </Alert>
    );
  }
  const { title, what } = oldest > tooLong ? t.late : t.normal;
  return (
    <Alert lead tone={oldest > tooLong ? "warning" : "info"} title={title(open, oldest)}>
      <Text>{what}</Text>
    </Alert>
  );
}
