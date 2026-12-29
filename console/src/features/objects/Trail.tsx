import { type Schemas, useAuditLines } from "#api";
import { useNamed } from "#i18n";
import { outcomeOf } from "#lib/outcome";
import {
  DataView,
  EventList,
  Identifier,
  Inline,
  KeyValueList,
  Link,
  ListFoot,
  Moment,
  RefreshButton,
  Stack,
  StatusBadge,
  Text,
} from "#ui";

import { useTexts } from "./texts";

/** The lines of the audit trail that name an object. */
export function Trail({ id }: { id: string }) {
  const t = useTexts();
  const lines = useAuditLines({ object: id });
  return (
    <Stack>
      <Inline justify="between">
        <Text muted>{t.trailIs}</Text>
        <Inline gap="large">
          <Link to={`/audit?object=${encodeURIComponent(id)}`}>{t.inAudit}</Link>
          <RefreshButton answer={lines} />
        </Inline>
      </Inline>
      <DataView
        answer={lines}
        what={t.lines}
        skeleton="table"
        empty={{ when: ({ items, whole }) => whole && items.length === 0, ...t.noLines }}
      >
        {({ items }) => (
          <>
            <EventList
              label={t.trail}
              byDay
              items={items.map((line) => ({
                key: String(line.number),
                at: line.at,
                title: line.operation,
                who: t.who(line.client, line.user),
                status: <Ended outcome={line.outcome} />,
                details: <Details line={line} />,
              }))}
            />
            <ListFoot {...lines.foot} />
          </>
        )}
      </DataView>
    </Stack>
  );
}

/** How it ended. That it went well is the usual, and is said quietly. */
function Ended({ outcome }: Pick<Schemas["AuditLine"], "outcome">) {
  const named = useNamed();
  const { name, why } = outcomeOf(outcome);
  if (name === "success")
    return (
      <Text inline muted>
        {named("outcome", name, name)}
      </Text>
    );
  return name === undefined ? (
    <Text inline fromServer>
      {why}
    </Text>
  ) : (
    <StatusBadge kind="outcome" name={name} />
  );
}

function Details({ line }: { line: Schemas["AuditLine"] }) {
  const t = useTexts();
  const { why } = outcomeOf(line.outcome);
  return (
    <KeyValueList
      items={[
        { label: t.at, value: <Moment at={line.at} exact /> },
        { label: t.door, value: line.door },
        {
          label: t.why,
          value:
            why === undefined ? null : (
              <Text inline fromServer>
                {why}
              </Text>
            ),
        },
        { label: t.request, value: <Identifier>{line.request}</Identifier> },
        { label: t.number, value: String(line.number) },
      ]}
    />
  );
}
