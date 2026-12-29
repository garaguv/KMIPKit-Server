import { useState } from "react";
import { useSearchParams } from "react-router";

import { useObjects, useTenants } from "#api";
import { useNamed } from "#i18n";
import {
  Checkbox,
  DataView,
  Filters,
  ListFoot,
  NotTaken,
  NumberInput,
  ObjectTable,
  PageHeader,
  RefreshButton,
  SearchInput,
  Select,
  TextInput,
} from "#ui";

import {
  applied,
  filtersIn,
  inSight,
  type ObjectFilters,
  states,
  taken,
  types,
  withFilters,
} from "./filters";
import { KmipFilters } from "./KmipFilters";
import { useTexts } from "./texts";

/** Every object of the server, whoever owns it. What is looked for is in the address. */
export function ObjectsScreen() {
  const t = useTexts();
  const [address, setAddress] = useSearchParams();
  const asked = filtersIn(address);
  const objects = useObjects(asked);
  const tenants = useTenants();
  const isFiltered = applied(asked).length > 0;
  return (
    <>
      <PageHeader
        title={t.title}
        description={t.description}
        actions={<RefreshButton answer={objects} />}
      />
      <NotTaken takes={taken} />
      <ObjectsFilters
        asked={asked}
        error={objects.error}
        onAsk={(filters) => {
          setAddress((now) => withFilters(now, filters));
        }}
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
              caption={t.title}
              ofTenants={tenants.all.length > 0}
              objects={items.map((known) => ({ id: known.id, tenant: known.tenant, known }))}
            />
            <ListFoot {...objects.foot} found={pages[0]?.found} />
          </>
        )}
      </DataView>
    </>
  );
}

interface ObjectsFiltersProps {
  /** What the list that is seen was asked for. */
  asked: ObjectFilters;
  onAsk: (filters: ObjectFilters) => void;
  /** Why it did not come. */
  error: Error | null;
}

function ObjectsFilters({ asked, onAsk, error }: ObjectsFiltersProps) {
  const t = useTexts();
  const named = useNamed();
  const tenants = useTenants();
  const [written, setWritten] = useState(asked);
  // Another address, as when one goes back, is another question: the controls say what it asks.
  const now = JSON.stringify(asked);
  const [seen, setSeen] = useState(now);
  if (seen !== now) {
    setSeen(now);
    setWritten(asked);
  }
  const write = (filters: ObjectFilters) => {
    setWritten({ ...written, ...filters });
  };
  const any = { value: "", label: t.any } as const;
  const stateNames = states.map((it) => ({ value: it, label: named("state", it, it) }));

  return (
    <Filters
      error={error}
      applied={applied(asked).map(({ name, value }) => ({
        label: t.filters[name],
        value:
          value === true
            ? t.yes
            : name === "state"
              ? named("state", asked[name] ?? "", "")
              : String(value),
        onRemove: () => {
          onAsk({ ...asked, [name]: undefined });
        },
      }))}
      onClear={() => {
        onAsk({});
      }}
      onSubmit={() => {
        onAsk(written);
      }}
      more={{
        inUse: applied(asked).filter(({ name }) => !inSight.includes(name)).length,
        controls: (
          <>
            <NumberInput
              label={t.filters.length}
              path="length"
              minimum={0}
              value={written.length}
              onChange={(length) => {
                write({ length });
              }}
            />
            <Checkbox
              label={t.filters.key_gone}
              path="key_gone"
              checked={written.key_gone ?? false}
              onChange={(gone) => {
                write({ key_gone: gone ? true : undefined });
              }}
            />
            <KmipFilters written={written} onWrite={write} />
          </>
        ),
      }}
    >
      <SearchInput
        label={t.filters.name}
        path="name"
        hint={t.whole}
        value={written.name ?? ""}
        onChange={(name) => {
          write({ name });
        }}
      />
      <Select
        label={t.filters.object_type}
        path="object_type"
        options={[any, ...types.map((it) => ({ value: it, label: it }))]}
        value={written.object_type ?? ""}
        onChange={(type) => {
          write({ object_type: type === "" ? undefined : type });
        }}
      />
      <Select
        label={t.filters.state}
        path="state"
        options={[any, ...stateNames]}
        value={written.state ?? ""}
        onChange={(state) => {
          write({ state: state === "" ? undefined : state });
        }}
      />
      <SearchInput
        label={t.filters.owner}
        path="owner"
        hint={t.whole}
        value={written.owner ?? ""}
        onChange={(owner) => {
          write({ owner });
        }}
      />
      {/* In a server with one there is nothing to choose, but what the address asks for is always said. */}
      {(tenants.all.length > 0 || asked.tenant !== undefined) && (
        <TextInput
          label={t.filters.tenant}
          path="tenant"
          known={tenants.all.map((value) => ({ value }))}
          value={written.tenant ?? ""}
          onChange={(tenant) => {
            write({ tenant });
          }}
        />
      )}
    </Filters>
  );
}
