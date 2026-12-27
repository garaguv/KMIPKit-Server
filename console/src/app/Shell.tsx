import { Outlet } from "react-router";

import { useSession } from "#api";
import { AppShell, type NavItem, Stack, Text } from "#ui";

import { Account } from "./Account";
import { screens } from "./screens";

const items: NavItem[] = [
  ...screens,
  ...(import.meta.env.DEV
    ? ([{ label: "Components", icon: "components", to: "/components" }] as const)
    : []),
];

/** What is around every screen, with what the session says. */
export function Shell() {
  const { product, notices } = useSession();
  return (
    <AppShell
      product={product.name}
      items={items}
      notices={notices}
      account={<Account />}
      foot={
        <Stack gap="none">
          <Text size="small">Version {product.version}</Text>
          <Text size="small" muted>
            {product.built_on}
          </Text>
        </Stack>
      }
    >
      <Outlet />
    </AppShell>
  );
}
