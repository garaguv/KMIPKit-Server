import { useSearchParams } from "react-router";

import { type Schemas, useAuditLines, useTenants } from "#api";
import { isInstant } from "#lib/dates";
import { mended } from "#lib/identifier";
import { useFormats, useNamed } from "#i18n";
import {
  DataView,
  DateTimeInput,
  EventList,
  Filters,
  Inline,
  ListFoot,
  NotTaken,
  Outcome,
  RefreshButton,
  Select,
  Stack,
  Text,
  TextInput,
} from "#ui";

import {
  addressWith,
  type Asked,
  askedIn,
  type FilterName,
  filterNames,
  inSight,
  results,
} from "./asked";
import { LineDetails } from "./LineDetails";
import { useTexts } from "./texts";

/** The names that some lines have, to offer them. To ask for all there are would leave another line. */
const namesIn = (
  lines: readonly Schemas["AuditLine"][],
  of: "client" | "operation" | "user",
): { value: string }[] =>
  Array.from(new Set(lines.map((line) => line[of]))).flatMap((value) =>
    value === null ? [] : { value },
  );

/** What is written in the controls until it is asked for, and the filters it was written over. */
export interface Draft {
  of: string;
  written: Asked;
}

interface LinesProps {
  /** It is of the whole screen: who looks at the other part and comes back finds it. */
  draft: Draft | undefined;
  onDraft: (draft: Draft | undefined) => void;
}

/** The lines of the trail, the newest first, by the filters that the address has. */
export function Lines({ draft, onDraft }: LinesProps) {
  const t = useTexts();
  const named = useNamed();
  const { dateTime } = useFormats();
  const [address, setAddress] = useSearchParams();
  const asked = askedIn(address);
  const lines = useAuditLines(asked);
  const tenants = useTenants();
  const items = lines.data?.items ?? [];

  // An address with other filters writes them in the controls.
  const now = JSON.stringify(asked);
  const written = draft?.of === now ? draft.written : asked;
  const write = (some: Partial<Asked>) => {
    onDraft({ of: now, written: { ...written, ...some } });
  };
  const search = (filters: Partial<Asked>) => {
    onDraft(undefined);
    const next = addressWith(address, filters);
    if (JSON.stringify(askedIn(next)) === now) lines.refetch();
    else setAddress(next);
  };

  const applied = filterNames.flatMap((name) => {
    const value = asked[name] ?? "";
    return value === "" ? [] : { name, value };
  });
  const said = (name: FilterName, value: string) => {
    if (name === "result") return named("outcome", value, value);
    const isMoment = name === "from" || name === "to";
    return isMoment && !Number.isNaN(Date.parse(value)) ? dateTime(value) : value;
  };

  return (
    <Stack>
      <NotTaken takes={{ result: results, from: isInstant, to: isInstant }} />
      <Filters
        error={lines.error}
        applied={applied.map(({ name, value }) => ({
          label: t.filters[name],
          value: said(name, value),
          onRemove: () => {
            search({ ...asked, [name]: undefined });
          },
        }))}
        onSubmit={() => {
          // What was pasted may be in capitals or without its dashes.
          search({ ...written, object: written.object && mended(written.object) });
        }}
        onClear={() => {
          search({});
        }}
        more={{
          inUse: applied.filter(({ name }) => !inSight.includes(name)).length,
          controls: (
            <>
              <TextInput
                label={t.filters.user}
                path="user"
                known={namesIn(items, "user")}
                value={written.user ?? ""}
                onChange={(user) => {
                  write({ user });
                }}
              />
              <TextInput
                label={t.filters.request}
                path="request"
                code
                pattern="[0-9a-f]{32}"
                value={written.request ?? ""}
                onChange={(request) => {
                  // Pasted, it may come in groups.
                  write({ request: request.replace(/[\s-]/g, "") });
                }}
              />
              <DateTimeInput
                label={t.filters.to}
                path="to"
                from={written.from}
                value={written.to}
                onChange={(to) => {
                  write({ to });
                }}
              />
            </>
          ),
        }}
      >
        <TextInput
          label={t.filters.object}
          path="object"
          code
          value={written.object ?? ""}
          onChange={(object) => {
            write({ object });
          }}
        />
        <TextInput
          label={t.filters.client}
          path="client"
          known={namesIn(items, "client")}
          value={written.client ?? ""}
          onChange={(client) => {
            write({ client });
          }}
        />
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
        <TextInput
          label={t.filters.operation}
          path="operation"
          hint={t.operationHint}
          known={namesIn(items, "operation")}
          value={written.operation ?? ""}
          onChange={(operation) => {
            write({ operation });
          }}
        />
        <Select
          label={t.filters.result}
          path="result"
          options={[
            { value: "", label: t.any },
            ...results.map((value) => ({ value, label: named("outcome", value, value) })),
          ]}
          value={written.result ?? ""}
          onChange={(result) => {
            write({ result: result === "" ? undefined : result });
          }}
        />
        <DateTimeInput
          label={t.filters.from}
          path="from"
          value={written.from}
          onChange={(from) => {
            write({ from });
          }}
        />
      </Filters>
      <Inline justify="between" gap="large">
        <Text size="small" muted>
          {t.cost}
        </Text>
        <RefreshButton answer={lines} />
      </Inline>
      <DataView
        answer={lines}
        what={t.lines.what}
        skeleton="table"
        empty={{
          when: ({ items: all, whole }) => whole && all.length === 0,
          title: t.lines.none.title,
          description: t.lines.none.description,
        }}
      >
        {({ items: all, pages }) => (
          <Stack gap="medium">
            {all.length === 0 ? (
              <Text>{t.lines.noneYet}</Text>
            ) : (
              <EventList
                label={t.title}
                byDay
                items={all.map((line) => ({
                  key: String(line.number),
                  at: line.at,
                  title: line.operation,
                  tenant: tenants.of(line.tenant),
                  who: t.lines.who(line.client, line.user, line.door),
                  about: line.object,
                  status: <Outcome>{line.outcome}</Outcome>,
                  details: <LineDetails line={line} />,
                }))}
              />
            )}
            <ListFoot
              {...lines.foot}
              hint={t.lines.lookedAt(
                pages.reduce((sum, page) => sum + page.looked_at, 0),
                pages.findLast((page) => page.back_to !== null)?.back_to ?? null,
              )}
            />
          </Stack>
        )}
      </DataView>
    </Stack>
  );
}
