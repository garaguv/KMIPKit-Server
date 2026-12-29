import { Outlet } from "react-router";

import { useSession } from "#api";
import { AppShell, Jump, type JumpPlace, type NavItem } from "#ui";

import { Account } from "./Account";
import { Foot } from "./Foot";
import { screens } from "./screens";
import { ServerStatus } from "./ServerStatus";
import { useTexts } from "./texts";

/**
 * Where what is written may take besides the screens: to the object with that identifier, and to those with that name. What
 * looks as an identifier goes first as one, and a UUID that was pasted with spaces or without its dashes is mended.
 */
function objectsOf(text: string, t: ReturnType<typeof useTexts>): JumpPlace[] {
  const digits = text.replace(/[\s\p{Pd}]/gu, "");
  const isUuid = /^[0-9a-f]{32}$/i.test(digits);
  const id = isUuid
    ? digits.toLowerCase().replace(/^(.{8})(.{4})(.{4})(.{4})/, "$1-$2-$3-$4-")
    : text;
  const byId: JumpPlace = {
    label: t.jump.byId(id),
    icon: "objects",
    to: `/objects/${encodeURIComponent(id)}`,
  };
  const byName: JumpPlace = {
    label: t.jump.byName(text),
    icon: "search",
    to: `/objects?name=${encodeURIComponent(text)}`,
  };
  return isUuid || /^[0-9a-f-]*\d[0-9a-f-]*$/i.test(text) ? [byId, byName] : [byName, byId];
}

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
      jump={<Jump hint={t.jump.hint} places={items} otherwise={(text) => objectsOf(text, t)} />}
      account={<Account />}
      foot={<Foot />}
      builtOn={product.built_on}
    >
      <Outlet />
    </AppShell>
  );
}
