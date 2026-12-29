import { useState } from "react";
import { useSearchParams } from "react-router";

import { useJournal, useMetrics, useStatus, useTenants } from "#api";
import { useNamed } from "#i18n";
import {
  Alert,
  DataView,
  EventList,
  Filters,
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
  TextInput,
} from "#ui";

import { EntryDetails } from "./EntryDetails";
import { useTexts } from "./texts";

/** What changes in the backend and in the catalogue and is not finished. The server finishes it: here one only sees it. */
export function JournalScreen() {
  const t = useTexts();
  const named = useNamed();
  const [address, setAddress] = useSearchParams();
  const tenant = address.get("tenant") ?? undefined;
  const journal = useJournal({ tenant });
  const tenants = useTenants();
  const ask = (chosen: string) => {
    setAddress((now) => {
      const next = new URLSearchParams(now);
      if (chosen === "") next.delete("tenant");
      else next.set("tenant", chosen);
      return next;
    });
  };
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
        {(tenants.all.length > 0 || tenant !== undefined) && (
          <OfTenant known={tenants.all} asked={tenant} onAsk={ask} />
        )}
        <DataView
          answer={journal}
          what={t.what}
          skeleton="table"
          empty={{
            when: ({ items, whole }) => whole && items.length === 0,
            ...(tenant === undefined
              ? t.none
              : { title: t.noneOf.title(tenant), description: t.noneOf.description }),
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
                      tenant: tenants.of(entry.tenant),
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

/** The operations of one tenant alone, in a server with several. */
function OfTenant({
  known,
  asked,
  onAsk,
}: {
  known: readonly string[];
  asked: string | undefined;
  /** With an empty text, those of all. */
  onAsk: (tenant: string) => void;
}) {
  const t = useTexts();
  const [written, setWritten] = useState(asked ?? "");
  // Another address, as when one goes back, is another question.
  const [seen, setSeen] = useState(asked);
  if (seen !== asked) {
    setSeen(asked);
    setWritten(asked ?? "");
  }
  const clear = () => {
    onAsk("");
  };
  return (
    <Filters
      applied={
        asked === undefined ? [] : [{ label: t.entry.tenant, value: asked, onRemove: clear }]
      }
      onClear={clear}
      onSubmit={() => {
        onAsk(written);
      }}
    >
      <TextInput
        label={t.entry.tenant}
        known={known.map((value) => ({ value }))}
        value={written}
        onChange={setWritten}
      />
    </Filters>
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
 * How much waits, and for how long. The metrics say it, which count all of it by the clock of the server and go on while
 * the list is that of when it was asked for. Whether it is too long depends on `journal.look_for_seconds`, which nothing
 * says here. If the server cannot settle it, why is said instead.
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
  return (
    <Alert lead tone="info" title={t.open.title(open, oldest)}>
      <Text>{t.open.what}</Text>
    </Alert>
  );
}
