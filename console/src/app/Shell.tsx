import { Outlet } from "react-router";

import { useSession } from "#api";
import { AppShell, type NavItem } from "#ui";

import { Account } from "./Account";
import { Foot } from "./Foot";
import { screens } from "./screens";
import { ServerStatus } from "./ServerStatus";
import { useTexts } from "./texts";

/** What is around every screen, with what the session says. */
export function Shell() {
  const t = useTexts();
  const { product, notices } = useSession();
  const items: NavItem[] = screens.map(({ name, group, icon, to }) => ({
    label: t.screens[name],
    group: group && t.groups[group],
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
      foot={<Foot />}
    >
      <Outlet />
    </AppShell>
  );
}
