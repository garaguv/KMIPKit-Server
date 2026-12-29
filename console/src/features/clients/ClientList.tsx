import { type Schemas, useClients, useSession, useTenants } from "#api";
import { useFormats } from "#i18n";
import {
  Badge,
  DataView,
  Inline,
  Name,
  RefreshButton,
  Stack,
  Table,
  type TableColumn,
  TenantName,
  Text,
} from "#ui";

import { Reach } from "./Operations";
import { Connected, hasSpecial, Special } from "./Special";
import { useTexts } from "./texts";
import { ToConfiguration } from "./ToConfiguration";

type Client = Schemas["Client"];

/** Every client of the file, to be compared: how it is known, and how much it may do. */
export function ClientList() {
  const t = useTexts();
  const { number } = useFormats();
  const clients = useClients();
  const tenants = useTenants();
  const { client: here } = useSession();
  const columns: TableColumn<Client>[] = [
    {
      key: "name",
      label: t.list.name,
      cell: ({ name, tenant }) => (
        <Stack gap="none">
          {name === here.name ? (
            <Inline>
              <Name>{name}</Name>
              <Badge label={t.you} tone="accent" />
            </Inline>
          ) : (
            <Text>
              <Name>{name}</Name>
            </Text>
          )}
          <TenantName>{tenants.of(tenant)}</TenantName>
        </Stack>
      ),
    },
    {
      key: "connections",
      label: t.list.connections,
      cell: ({ connections }) => <Connected connections={connections} />,
    },
    {
      key: "operations",
      label: t.operations.title,
      // What is unusual goes with it, and not in a column that says "none" in almost every row.
      cell: (client) => (
        <Stack gap="tiny">
          <Reach operations={client.operations} />
          {hasSpecial(client) && <Special client={client} />}
        </Stack>
      ),
    },
    {
      key: "certificate",
      label: t.certificate.title,
      hideNarrow: true,
      cell: ({ certificate: { by } }) => (
        <Stack gap="none">
          <Text>{t.enrolled[by].how}</Text>
          <Text size="small" muted>
            {t.enrolled[by].renewed}
          </Text>
        </Stack>
      ),
    },
    {
      key: "users",
      label: t.users.title,
      hideNarrow: true,
      cell: ({ users, kmip_users }) =>
        users.length === 0 ? null : (
          <Inline gap="tiny">
            <Text inline>{number(users.length)}</Text>
            {kmip_users !== null && <Badge label={t.users.andKmip} />}
          </Inline>
        ),
    },
  ];
  return (
    <Stack gap="medium">
      <Inline justify="between">
        <Text muted>{t.list.about}</Text>
        <Inline gap="medium">
          <ToConfiguration setting="clients" what={t.title} />
          <RefreshButton answer={clients} />
        </Inline>
      </Inline>
      <DataView
        answer={clients}
        what={t.list.what}
        skeleton="table"
        empty={{
          when: ({ items }) => items.length === 0,
          title: t.list.none.title,
          description: t.list.none.description,
        }}
      >
        {({ items }) => (
          <Table
            caption={t.title}
            captionHidden
            columns={columns}
            rows={items}
            rowKey={({ name }) => name}
            rowTo={({ name }) => `/clients/${encodeURIComponent(name)}`}
          />
        )}
      </DataView>
    </Stack>
  );
}
