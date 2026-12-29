import { useMemo } from "react";
import { useSearchParams } from "react-router";

import { useObjects, usePlugin, useTenants } from "#api";
import { eachOnce } from "#lib/filters";
import { defaultTenant } from "#lib/tenant";
import { useNamed } from "#i18n";
import {
  DataView,
  FilterBar,
  type Filtered,
  filtersOf,
  ListFoot,
  Live,
  NotTaken,
  ObjectTable,
  PageHeader,
} from "#ui";

import { addressOf, askedFor, fieldsOf, filteredIn, taken } from "./filters";
import { useTexts } from "./texts";

/** Every object of the server, whoever owns it, brought up to date by itself. What is looked for is in the address. */
export function ObjectsScreen() {
  const t = useTexts();
  const [address, setAddress] = useSearchParams();
  const tenants = useTenants();
  const filtered = filteredIn(address);
  const fields = useFields(filtered);
  const asked = askedFor(filtersOf(filtered, fields, "text"));
  const objects = useObjects(asked, true);
  const isFiltered = asked.filter !== undefined;
  const filter = (next: Filtered) => {
    setAddress((now) => addressOf(now, next));
  };
  return (
    <>
      <PageHeader
        title={t.title}
        description={t.description}
        actions={<Live live={objects.live} answer={objects} />}
      />
      <NotTaken takes={taken} />
      <FilterBar
        fields={fields}
        text={{ field: "text", label: t.namesAndIdentifiers }}
        value={filtered}
        onChange={filter}
        error={objects.error}
      />
      <DataView
        answer={objects}
        what={t.objects}
        skeleton="table"
        empty={{
          when: ({ items, whole }) => whole && items.length === 0,
          ...(isFiltered ? t.noneLikeThat : t.none),
        }}
      >
        {({ items, pages }) => (
          <>
            <ObjectTable
              // Of another question nothing is new.
              key={asked.filter}
              isLive
              caption={t.title}
              ofTenants={tenants.all.length > 0}
              objects={items.map((known) => ({ id: known.id, tenant: known.tenant, known }))}
              onFilter={(one) => {
                filter({ ...filtered, filters: eachOnce([...filtered.filters, one]) });
              }}
            />
            <ListFoot {...objects.foot} found={pages[0]?.found} />
          </>
        )}
      </DataView>
    </>
  );
}

/** What the list may be filtered by, with what is known of this server to offer it. */
function useFields({ filters }: Filtered) {
  const t = useTexts();
  const named = useNamed();
  const tenants = useTenants().all;
  const supports = usePlugin().data?.capabilities.supports;
  // In a server with one there is nothing to choose, but what the address asks for is always said.
  const hasTenants = tenants.length > 0 || filters.some(({ field }) => field === "tenant");
  return useMemo(
    () =>
      fieldsOf(
        {
          label: t.filters,
          yes: t.yes,
          no: t.no,
          type: (name) => named("type", name, name),
          state: (name) => named("state", name, name),
          means: (name) => named("state_means", name, ""),
        },
        {
          tenants: hasTenants ? [...new Set([defaultTenant, ...tenants])] : [],
          algorithms: [...new Set(supports?.flatMap(({ algorithm }) => algorithm ?? []))].sort(),
        },
      ),
    [t, named, hasTenants, tenants, supports],
  );
}
