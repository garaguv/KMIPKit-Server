import { type Schemas, useTickets } from "#api";
import { useFormats } from "#i18n";
import {
  DataView,
  Identifier,
  ListFoot,
  Moment,
  Name,
  RefreshButton,
  Section,
  Stack,
  Table,
  Text,
} from "#ui";

import { useTexts } from "./texts";

interface ConnectionsProps {
  client: Schemas["ClientDetail"];
}

/** What a client has now: its connections with this node, and its tickets, which are good in every node. */
export function Connections({ client }: ConnectionsProps) {
  const t = useTexts();
  return (
    <Stack>
      <Section title={t.connections.title} description={t.connections.about}>
        {client.open.length === 0 ? (
          <Text>{t.connections.none}</Text>
        ) : (
          <Table
            caption={t.connections.table}
            captionHidden
            columns={[
              {
                key: "address",
                label: t.connections.address,
                cell: ({ address }) => <Identifier>{address}</Identifier>,
              },
              {
                key: "whose",
                label: t.connections.whose,
                cell: ({ kmip_user }) =>
                  kmip_user ? t.connections.ofKmipUser : t.connections.ofClient,
              },
              {
                key: "certificate",
                label: t.certificate.fingerprint,
                hideNarrow: true,
                cell: ({ certificate_sha256 }) => <Identifier>{certificate_sha256}</Identifier>,
              },
            ]}
            rows={client.open}
            rowKey={({ address }) => address}
          />
        )}
      </Section>
      <Tickets client={client} />
    </Stack>
  );
}

function Tickets({ client: { name, operations } }: ConnectionsProps) {
  const t = useTexts();
  const { number } = useFormats();
  const tickets = useTickets(name);
  return (
    <Section
      title={t.tickets.title}
      description={t.tickets.about}
      actions={<RefreshButton answer={tickets} />}
    >
      <DataView
        answer={tickets}
        what={t.tickets.what}
        skeleton="table"
        empty={{
          when: ({ items, whole }) => whole && items.length === 0,
          title: t.tickets.none.title,
          description: operations.includes("Login")
            ? t.tickets.none.description
            : t.tickets.none.noLogin,
        }}
      >
        {({ items }) => (
          <Stack gap="medium">
            <Table
              caption={t.tickets.table}
              captionHidden
              columns={[
                {
                  key: "user",
                  label: t.users.name,
                  cell: ({ user }) => (user === null ? t.tickets.noUser : <Name>{user}</Name>),
                },
                {
                  key: "ends",
                  label: t.tickets.ends,
                  cell: ({ ends_at }) => <Moment at={ends_at} />,
                },
                {
                  key: "left",
                  label: t.tickets.left,
                  align: "end",
                  cell: ({ requests_left }) =>
                    requests_left === null ? t.tickets.noLimit : number(requests_left),
                },
                {
                  key: "certificate",
                  label: t.certificate.fingerprint,
                  hideNarrow: true,
                  cell: ({ certificate_sha256 }) => <Identifier>{certificate_sha256}</Identifier>,
                },
              ]}
              rows={items}
              // A ticket has no name that may be told: two may be the same in all that is seen.
              rowKey={(ticket) => String(items.indexOf(ticket))}
            />
            <ListFoot {...tickets.foot} />
          </Stack>
        )}
      </DataView>
    </Section>
  );
}
