import { useParams } from "react-router";

import { useClient, useSession, useTenants } from "#api";
import {
  Breadcrumbs,
  DataView,
  Inline,
  Link,
  NotTaken,
  PageHeader,
  RefreshButton,
  Stack,
  Tabs,
  TenantName,
} from "#ui";

import { Connections } from "./Connections";
import { Permissions } from "./Permissions";
import { Connected, hasSpecial, Special } from "./Special";
import { useTexts } from "./texts";
import { usePart } from "./usePart";
import { Users } from "./Users";

const parts = ["permissions", "users", "connections"] as const;

/** One client: how it is known, what it may do, its users, and what it has open now. */
export function ClientScreen() {
  const t = useTexts();
  const { name = "" } = useParams();
  const client = useClient(name);
  const { client: here } = useSession();
  const tenants = useTenants();
  const tenant = client.data && tenants.of(client.data.tenant);
  const [part, choose] = usePart(parts);
  const inAddress = encodeURIComponent(name);
  return (
    <>
      <Breadcrumbs items={[{ label: t.title, to: "/clients" }]} here={name} />
      <PageHeader
        title={name}
        description={name === here.name ? t.client.yours : t.client.description}
        facts={tenant && <TenantName>{tenant}</TenantName>}
        actions={
          <Inline gap="medium">
            <Link to={`/objects?owner=${inAddress}`}>{t.client.objects}</Link>
            <Link to={`/audit?client=${inAddress}`}>{t.client.trail}</Link>
            <RefreshButton answer={client} />
          </Inline>
        }
      />
      <NotTaken takes={{ part: parts }} />
      <DataView answer={client} what={t.client.what} empty="never">
        {(it) => (
          <Stack>
            <Inline gap="large">
              <Connected connections={it.open.length} />
              {hasSpecial(it) && <Special client={it} />}
            </Inline>
            <Tabs
              label={t.client.parts}
              value={part}
              onChange={choose}
              tabs={[
                {
                  value: "permissions",
                  label: t.client.permissions,
                  content: <Permissions client={it} />,
                },
                { value: "users", label: t.users.title, content: <Users client={it} /> },
                {
                  value: "connections",
                  label: t.connections.tab,
                  content: <Connections client={it} />,
                },
              ]}
            />
          </Stack>
        )}
      </DataView>
    </>
  );
}
