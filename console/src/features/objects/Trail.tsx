import { type Schemas, useAuditLines, useTenants } from "#api";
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
  Outcome,
  RefreshButton,
  Stack,
  Text,
} from "#ui";

import { useTexts } from "./texts";

/** The lines of the audit trail that name an object. */
export function Trail({ id, tenant }: { id: string; tenant: string }) {
  const t = useTexts();
  const tenants = useTenants();
  // Another tenant may have an object with the same identifier, whose lines are not of this one.
  const lines = useAuditLines({ object: id, tenant });
  const ofTenant = tenants.of(tenant);
  const inAudit = `/audit?object=${encodeURIComponent(id)}${
    ofTenant === undefined ? "" : `&tenant=${encodeURIComponent(ofTenant)}`
  }` as const;
  return (
    <Stack>
      <Inline justify="between">
        <Text muted>{t.trailIs}</Text>
        <Inline gap="large">
          <Link to={inAudit}>{t.inAudit}</Link>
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
                who: t.who(line.client, line.user, line.door),
                status: <Outcome>{line.outcome}</Outcome>,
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
