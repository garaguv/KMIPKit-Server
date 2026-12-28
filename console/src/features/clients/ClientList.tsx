import { type Schemas, useClients, useSession } from "#api";
import { useFormats } from "#i18n";
import {
  Badge,
  DataView,
  Inline,
  RefreshButton,
  Stack,
  StatusBadge,
  Table,
  type TableColumn,
  Text,
} from "#ui";

import { opensSomething } from "./groups";
import { Reach } from "./Operations";
import { useTexts } from "./texts";
import { ToConfiguration } from "./ToConfiguration";

type Client = Schemas["Client"];

/** Every client of the file, to be compared: how it is known, and how much it may do. */
export function ClientList() {
  const t = useTexts();
  const { number } = useFormats();
  const clients = useClients();
  const { client: here } = useSession();
  const columns: TableColumn<Client>[] = [
    {
      key: "name",
      label: t.list.name,
      cell: ({ name }) =>
        name === here.name ? (
          <Inline>
            <Text inline>{name}</Text>
            <Badge label={t.you} tone="accent" />
          </Inline>
        ) : (
          name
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
      key: "operations",
      label: t.operations.title,
      cell: ({ operations }) => <Reach operations={operations} />,
    },
    { key: "special", label: t.special.title, cell: (client) => <Special client={client} /> },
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
    {
      key: "connections",
      label: t.list.connections,
      align: "end",
      cell: ({ connections }) => number(connections),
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

/** What it may do besides its operations: nothing, most often. */
function Special({ client: { console, process_with_keys, operations } }: { client: Client }) {
  const t = useTexts();
  if (console === null && process_with_keys.length === 0)
    return <Text muted>{t.special.none}</Text>;
  return (
    <Inline gap="tiny">
      {console !== null && (
        <StatusBadge
          tone={console === "change" ? "info" : "neutral"}
          label={t.special.console[console].short}
        />
      )}
      {process_with_keys.length > 0 && (
        <StatusBadge
          tone={opensSomething(operations) ? "warning" : "neutral"}
          label={opensSomething(operations) ? t.special.keys.opens : t.special.keys.unused}
        />
      )}
    </Inline>
  );
}
