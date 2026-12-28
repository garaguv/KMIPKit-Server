import { useJournal, useStatus } from "#api";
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
  Stack,
  StatusBadge,
  Text,
} from "#ui";

import { EntryDetails } from "./EntryDetails";
import { useTexts } from "./texts";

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
          <Stack gap="medium">
            <Prose>{t.rule}</Prose>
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
        )}
      </DataView>
      <Prose>{t.ended}</Prose>
    </>
  );
}

/** What keeps the server from settling any of it, if something does. The status says it, and leaves no line in the trail. */
function Stopped() {
  const t = useTexts();
  const { data } = useStatus();
  if (data === undefined) return null;
  const { restored, backend } = data;
  if (restored !== null) {
    return (
      <Alert
        tone="warning"
        title={t.restored.title}
        actions={<Link to="/comparison">{t.restored.go}</Link>}
      >
        <Text>{t.restored.what}</Text>
      </Alert>
    );
  }
  if (backend.state !== "down" && backend.state !== "settling") return null;
  const { title, what } = t.stopped[backend.state];
  return (
    <Alert
      tone={backend.state === "down" ? "warning" : "info"}
      title={title}
      actions={<Link to="/backend">{t.backend}</Link>}
    >
      <Stack gap="tiny">
        <Text>{what}</Text>
        {backend.why !== null && <Text fromServer>{backend.why}</Text>}
      </Stack>
    </Alert>
  );
}
