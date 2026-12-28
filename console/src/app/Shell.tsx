import { Outlet } from "react-router";

import { useSession } from "#api";
import { AppShell, type NavItem, Stack, Text } from "#ui";

import { Account } from "./Account";
import { screens } from "./screens";
import { ServerStatus } from "./ServerStatus";
import { useTexts } from "./texts";

/** What is around every screen, with what the session says. */
export function Shell() {
  const t = useTexts();
  const { product, notices } = useSession();
  const items: NavItem[] = screens.map(({ name, icon, to }) => ({
    label: t.screens[name],
    icon,
    to,
  }));
  if (import.meta.env.DEV) {
    items.push({ label: t.components, icon: "components", to: "/components" });
  }
  return (
    <AppShell
      product={product.name}
      items={items}
      notices={notices}
      status={<ServerStatus />}
      account={<Account />}
      foot={
        <Stack gap="none">
          <Text size="small">{t.version(product.version)}</Text>
          <Text size="small" muted fromServer>
            {product.built_on}
          </Text>
        </Stack>
      }
    >
      <Outlet />
    </AppShell>
  );
}
