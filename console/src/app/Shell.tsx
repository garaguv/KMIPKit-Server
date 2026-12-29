import { useState } from "react";
import { Outlet, useLocation } from "react-router";

import { useSession, useTenants, VisitContext } from "#api";
import { useKmipPlaces } from "#features/kmip";
import { isUuid, mended } from "#lib/identifier";
import { quoted } from "#lib/filters";
import { defaultTenant, objectPath } from "#lib/tenant";
import { AppShell, Jump, type JumpPlace, type NavItem } from "#ui";

import { Account } from "./Account";
import { Environment } from "./Environment";
import { screens } from "./screens";
import { ServerStatus } from "./ServerStatus";
import { useTexts } from "./texts";

/**
 * Where what is written may take besides the screens: to the object with that identifier, and to those with that name. What
 * looks as an identifier goes first as one, and a UUID that was pasted with spaces or without its dashes is mended.
 */
function objectsOf(
  text: string,
  t: ReturnType<typeof useTexts>,
  tenants: readonly string[],
): JumpPlace[] {
  const id = mended(text);
  const byId: JumpPlace = {
    label: t.jump.byId(id),
    icon: "objects",
    to: objectPath(id),
  };
  // The same identifier may be of another in each tenant.
  const inOthers = tenants
    .filter((tenant) => tenant !== defaultTenant)
    .map((tenant): JumpPlace => ({
      label: t.jump.byIdIn(id, tenant),
      icon: "objects",
      to: objectPath(id, tenant),
    }));
  const byName: JumpPlace = {
    label: t.jump.byName(text),
    icon: "search",
    to: `/objects?query=${encodeURIComponent(quoted(text))}`,
  };
  return isUuid(text) || /^[0-9a-f-]*\d[0-9a-f-]*$/i.test(text)
    ? [byId, ...inOthers, byName]
    : [byName, byId, ...inOthers];
}

/** What is around every screen, with what the session says. */
export function Shell() {
  const t = useTexts();
  const { product } = useSession();
  const tenants = useTenants().all;
  const { key } = useLocation();
  const [looks, setLooks] = useState(false);
  const kmip = useKmipPlaces(looks);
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
      status={
        <>
          <ServerStatus />
          <Environment />
        </>
      }
      jump={
        <Jump
          hint={tenants.length > 0 ? t.jump.hintOfTenants : t.jump.hint}
          places={[...items, ...kmip.forms]}
          otherwise={(text) => [...kmip.like(text), ...objectsOf(text, t, tenants)]}
          onOpen={() => {
            setLooks(true);
          }}
        />
      }
      account={<Account />}
      builtOn={product.built_on}
    >
      <VisitContext value={key}>
        <Outlet />
      </VisitContext>
    </AppShell>
  );
}
