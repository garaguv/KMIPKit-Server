import { type Schemas, useKmipUsers, useSession } from "#api";
import {
  Alert,
  Badge,
  DataView,
  Identifier,
  Inline,
  ListFoot,
  Moment,
  Name,
  RefreshButton,
  Secret,
  Section,
  Stack,
  Table,
  Text,
} from "#ui";

import { OperationNames, Reach } from "./Operations";
import { useTexts } from "./texts";
import { ToConfiguration } from "./ToConfiguration";

interface UsersProps {
  client: Schemas["ClientDetail"];
}

/** The users of a client: those of the file, and those that KMIP made. */
export function Users({ client }: UsersProps) {
  const t = useTexts();
  const session = useSession();
  const { name, users, kmip_users } = client;
  return (
    <Stack>
      <Section
        title={t.users.file.title}
        description={t.users.file.about}
        actions={
          <ToConfiguration setting="clients[].users" client={name} what={t.users.file.title} />
        }
      >
        {users.length === 0 ? (
          <Text>{t.users.file.none}</Text>
        ) : (
          <Table
            caption={t.users.file.table}
            captionHidden
            columns={[
              {
                key: "name",
                label: t.users.name,
                cell: (user) => (
                  <Inline>
                    <Name>{user.name}</Name>
                    {name === session.client.name && user.name === session.user.name && (
                      <Badge label={t.you} tone="accent" />
                    )}
                  </Inline>
                ),
              },
              // The contract gives the name alone, and a file with a user and no hash is refused.
              { key: "password", label: t.users.password, cell: () => <Secret set /> },
            ]}
            rows={users}
            rowKey={(user) => user.name}
          />
        )}
      </Section>
      <Section
        title={t.users.groups.title}
        description={t.users.groups.about}
        actions={
          <ToConfiguration
            setting="clients[].kmip_users"
            client={name}
            what={t.users.groups.title}
          />
        }
      >
        {kmip_users === null || kmip_users.groups.length === 0 ? (
          <Text>{kmip_users === null ? t.users.groups.off : t.users.groups.none}</Text>
        ) : (
          <Table
            caption={t.users.groups.table}
            captionHidden
            columns={[
              {
                key: "name",
                label: t.users.groups.name,
                cell: (group) => <Name>{group.name}</Name>,
              },
              {
                key: "operations",
                label: t.operations.title,
                cell: ({ operations }) =>
                  operations.length === 0 ? (
                    <Reach operations={operations} />
                  ) : (
                    <OperationNames operations={operations} />
                  ),
              },
            ]}
            rows={kmip_users.groups}
            rowKey={(group) => group.name}
          />
        )}
      </Section>
      <KmipUsers client={client} />
    </Stack>
  );
}

/** They are asked for though the client can have none now: those that there were stay in the catalogue. */
function KmipUsers({ client: { name, kmip_users } }: UsersProps) {
  const t = useTexts();
  const made = useKmipUsers(name);
  return (
    <Section
      title={t.users.made.title}
      description={t.users.made.about}
      actions={<RefreshButton answer={made} />}
    >
      <DataView
        answer={made}
        what={t.users.made.what}
        skeleton="table"
        empty={{
          when: ({ items, whole }) => whole && items.length === 0,
          title: t.users.made.none.title,
          description: kmip_users === null ? t.users.made.none.off : t.users.made.none.description,
        }}
      >
        {({ items }) => (
          <Stack gap="medium">
            {kmip_users === null && (
              <Alert tone="warning" title={t.users.made.off.title}>
                <Text>{t.users.made.off.why}</Text>
              </Alert>
            )}
            <Table
              caption={t.users.made.table}
              captionHidden
              columns={[
                { key: "name", label: t.users.name, cell: (user) => <Name>{user.name}</Name> },
                {
                  key: "groups",
                  label: t.users.made.groups,
                  cell: ({ groups }) =>
                    groups.length === 0 ? null : <Name>{groups.join(", ")}</Name>,
                },
                {
                  key: "operations",
                  label: t.operations.title,
                  cell: ({ operations }) => <Reach operations={operations} />,
                },
                {
                  key: "credentials",
                  label: t.users.made.getsIn,
                  cell: ({ has_password, has_certificate }) => {
                    if (has_password && has_certificate) return t.users.made.with.both;
                    if (has_password) return t.users.made.with.password;
                    return has_certificate ? t.users.made.with.certificate : null;
                  },
                },
                {
                  key: "at",
                  label: t.users.made.at,
                  hideNarrow: true,
                  cell: ({ made_at }) => <Moment at={made_at} />,
                },
                {
                  key: "id",
                  label: t.users.made.id,
                  hideNarrow: true,
                  cell: ({ id }) => <Identifier>{id}</Identifier>,
                },
              ]}
              rows={items}
              rowKey={({ id }) => id}
            />
            <ListFoot {...made.foot} />
          </Stack>
        )}
      </DataView>
    </Section>
  );
}
