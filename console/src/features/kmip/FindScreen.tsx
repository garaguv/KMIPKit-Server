import { type ReactNode, useState } from "react";
import { useSearchParams } from "react-router";

import { kmipText, type KmipValue, type KmipValues } from "#lib/kmip";
import { type Failure, useFailureText, useNamed } from "#i18n";
import { type Filters, type KmipAnswer, type Schemas, useObjects, useSendKmip } from "#api";
import {
  Arrival,
  Button,
  Checkbox,
  CopyButton,
  DateTimeInput,
  Disclosure,
  EmptyState,
  Form,
  Grid,
  Identifier,
  Inline,
  KeyMark,
  Link,
  ListFoot,
  Moment,
  NumberInput,
  Section,
  Select,
  Skeleton,
  Stack,
  StatusBadge,
  Table,
  Text,
  TextInput,
} from "#ui";

import { Fate } from "./Fate";
import { Described, type Description, type Kmip, KmipPage, Tag } from "./KmipPage";
import { said } from "./newObject";
import { UsesInput } from "./NewObjectFields";
import { useTexts } from "./texts";
import { useOperation } from "./useOperation";

/** How many are asked for at a time. */
const aPage = 50;

/** Looks for objects of the client by what they are. */
export function FindScreen() {
  const t = useTexts();
  return (
    <KmipPage title={t.find.title} description={t.find.description} inside={[]} operation="Locate">
      {(kmip) => (
        <Described>{(description) => <Find kmip={kmip} description={description} />}</Described>
      )}
    </KmipPage>
  );
}

/** What is looked for. An empty text, and what there is not, is any. */
interface Sought {
  name: string;
  type: string;
  state: string;
  algorithm: string;
  length: number | undefined;
  uses: readonly string[];
  from: string | undefined;
  to: string | undefined;
  destroyed: boolean;
}

/** What is said of a search, as it goes in the address: whoever goes to an object and comes back finds it written. */
const addressOf = ({ length, uses, destroyed, ...texts }: Sought) =>
  Object.fromEntries(
    Object.entries({
      ...texts,
      length: length?.toString(),
      uses: uses.join("|"),
      destroyed: destroyed ? "true" : "",
    }).filter((it): it is [string, string] => it[1] !== undefined && it[1] !== ""),
  );
function soughtIn(address: URLSearchParams): Sought {
  const text = (name: string) => address.get(name) ?? "";
  const isDate = (name: string) => !Number.isNaN(Date.parse(text(name)));
  return {
    name: text("name"),
    type: text("type"),
    state: text("state"),
    algorithm: text("algorithm"),
    length: /^\d{1,9}$/.test(text("length")) ? Number(text("length")) : undefined,
    uses: text("uses").split("|").filter(Boolean),
    from: isDate("from") ? text("from") : undefined,
    to: isDate("to") ? text("to") : undefined,
    destroyed: text("destroyed") === "true",
  };
}

/** The search as KMIP asks for it. */
function searchOf({ destroyed, ...sought }: Sought): KmipValues {
  const { from, to, state } = sought;
  // With one date alone KMIP finds that very second, so the other end is one that nothing is beyond.
  const dates = [from ?? "1970-01-01T00:00:00Z", to ?? "9999-12-31T23:59:59Z"];
  return {
    // What is destroyed is not looked for unless it is said.
    StorageStatusMask:
      destroyed || state.startsWith("Destroyed")
        ? ["OnLineStorage", "DestroyedStorage"]
        : undefined,
    Attributes: {
      Name: said(sought.name),
      ObjectType: said(sought.type),
      State: said(state),
      CryptographicAlgorithm: said(sought.algorithm),
      CryptographicLength: sought.length,
      CryptographicUsageMask: sought.uses.length === 0 ? undefined : sought.uses,
      InitialDate: from === undefined && to === undefined ? undefined : dates,
    },
  };
}

/** The same search for the list of the console, as far as it can look: it says the name and the state of each. */
const likeThem = (client: string, sought: Sought): Filters<"listObjects"> => ({
  owner: client,
  name: said(sought.name),
  object_type: said(sought.type) as Schemas["ObjectType"] | undefined,
  state: said(sought.state) as Schemas["State"] | undefined,
  algorithm: said(sought.algorithm),
  length: sought.length,
  usage: said(sought.uses.join("|")),
});

interface Found {
  like: Filters<"listObjects">;
  /** What was asked, for the next page to ask for the same. */
  search: KmipValues;
  ids: string[];
  /** How many there are, if the server counted them. */
  count: number | undefined;
  more: boolean;
}

const listOf = (value: KmipValue | undefined) =>
  value === undefined ? [] : Array.isArray(value) ? (value as readonly KmipValue[]) : [value];

function Find({ kmip, description }: { kmip: Kmip; description: Description }) {
  const t = useTexts();
  const named = useNamed();
  const send = useSendKmip();
  const { ask, outcome } = useOperation();
  const [address, setAddress] = useSearchParams();
  const [sought, setSought] = useState(() => soughtIn(address));
  const [found, setFound] = useState<Found>();
  const [next, setNext] = useState<{ busy: boolean; error?: Failure }>({ busy: false });
  const change = (part: Partial<Sought>) => {
    setSought({ ...sought, ...part });
  };
  const { ObjectType = [], State = [], CryptographicAlgorithm = [] } = description.enumerations;
  const limit = Math.min(aPage, kmip.limits.items_of_a_search);

  /** A page of a search, after the objects there are. */
  const pageOf = (search: KmipValues, before: readonly string[]) => ({
    MaximumItems: limit,
    OffsetItems: before.length === 0 ? undefined : before.length,
    ...search,
  });

  function add({ search, like, ids: before }: Pick<Found, "search" | "like" | "ids">) {
    return ({ values }: KmipAnswer) => {
      const page = listOf(values.UniqueIdentifier).map(kmipText);
      const { LocatedItems: all } = values;
      const count = typeof all === "number" ? all : undefined;
      // One that was made meanwhile moves the others by one place.
      const ids = [...new Set([...before, ...page])];
      const more =
        page.length > 0 &&
        (count === undefined ? page.length === limit : before.length + page.length < count);
      setFound({ search, like, ids, count, more });
    };
  }

  async function goOn(before: Found) {
    setNext({ busy: true });
    try {
      add(before)(await send("Locate", pageOf(before.search, before.ids)));
      setNext({ busy: false });
    } catch (error) {
      setNext({ busy: false, error: error as Failure });
    }
  }

  const more = [
    sought.algorithm !== "",
    sought.length !== undefined,
    sought.uses.length > 0,
    sought.from !== undefined,
    sought.to !== undefined,
    sought.destroyed,
  ].filter(Boolean).length;

  const choice = (names: readonly string[], kind?: "state") => [
    { value: "", label: t.find.any },
    ...names.map((it) => ({ value: it, label: kind === undefined ? it : named(kind, it, it) })),
  ];

  return (
    <Stack>
      <Form
        submitLabel={t.find.submit}
        onSubmit={async () => {
          setFound(undefined);
          setNext({ busy: false });
          setAddress(addressOf(sought), { replace: true });
          const search = searchOf(sought);
          const answer = await ask("Locate", pageOf(search, []));
          if (answer === undefined) return;
          add({ search, like: likeThem(kmip.client, sought), ids: [] })(answer);
        }}
      >
        <Grid>
          <TextInput
            label={t.name.label}
            hint={t.find.whole}
            actions={<Tag name="Name" />}
            value={sought.name}
            onChange={(name) => {
              change({ name });
            }}
          />
          <Select
            label={t.find.type}
            actions={<Tag name="ObjectType" />}
            options={choice(ObjectType)}
            value={sought.type}
            onChange={(type) => {
              change({ type });
            }}
          />
          <Select
            label={t.find.state}
            actions={<Tag name="State" />}
            options={choice(State, "state")}
            value={sought.state}
            onChange={(state) => {
              change({ state });
            }}
          />
        </Grid>
        <Disclosure
          title={t.find.more}
          description={more === 0 ? t.find.moreOf : t.find.moreSaid(more)}
        >
          <Grid>
            <Select
              label={t.algorithm.label}
              actions={<Tag name="CryptographicAlgorithm" />}
              options={choice(CryptographicAlgorithm)}
              value={sought.algorithm}
              onChange={(algorithm) => {
                change({ algorithm });
              }}
            />
            <NumberInput
              label={t.length.label}
              actions={<Tag name="CryptographicLength" />}
              unit={t.length.unit}
              minimum={0}
              value={sought.length}
              onChange={(length) => {
                change({ length });
              }}
            />
          </Grid>
          <UsesInput
            description={description}
            among={description.masks.CryptographicUsageMask ?? []}
            optional
            value={sought.uses}
            onChange={(uses) => {
              change({ uses });
            }}
          />
          <Grid>
            <DateTimeInput
              label={t.find.from}
              actions={<Tag name="InitialDate" />}
              value={sought.from}
              onChange={(from) => {
                change({ from });
              }}
            />
            <DateTimeInput
              label={t.find.until}
              actions={<Tag name="InitialDate" />}
              value={sought.to}
              onChange={(to) => {
                change({ to });
              }}
            />
          </Grid>
          <Checkbox
            label={t.find.destroyed}
            actions={<Tag name="StorageStatusMask" />}
            checked={sought.destroyed}
            onChange={(destroyed) => {
              change({ destroyed });
            }}
          />
        </Disclosure>
      </Form>
      <Fate operation="Locate" client={kmip.client} outcome={outcome} />
      {found !== undefined && (
        <Arrival label={t.find.found}>
          <Section
            title={t.find.found}
            description={t.find.ofTheClient(kmip.client)}
            actions={
              <Link to={`/objects?owner=${encodeURIComponent(kmip.client)}`}>{t.find.all}</Link>
            }
          >
            {found.ids.length === 0 ? (
              <EmptyState {...t.find.none} />
            ) : (
              <>
                <Results
                  key={JSON.stringify(found.like)}
                  caption={t.find.ofTheClient(kmip.client)}
                  ids={found.ids}
                  like={found.like}
                />
                <ListFoot
                  shown={found.ids.length}
                  found={found.count === undefined ? null : { count: found.count, or_more: false }}
                  more={found.more}
                  busy={next.busy}
                  error={next.error}
                  onMore={() => {
                    void goOn(found);
                  }}
                />
              </>
            )}
          </Section>
        </Arrival>
      )}
    </Stack>
  );
}

interface ResultsProps {
  caption: string;
  ids: readonly string[];
  like: Filters<"listObjects">;
}

/**
 * What was found, as in the list of the objects. KMIP gives the identifiers alone: the rest is what the console says of
 * those that are like that, and one that it does not have yet is known by its identifier.
 */
function Results({ caption, ids, like }: ResultsProps) {
  const t = useTexts();
  const say = useFailureText();
  const { data, error, foot } = useObjects(like);
  if (data === undefined && error === null)
    return (
      <>
        <Skeleton shape="table" />
        <Text muted>{t.find.names}</Text>
      </>
    );
  const known = new Map(data?.items.map((it) => [it.id, it]));
  const some = ids.some((id) => !known.has(id));
  const unknown = <Text muted>{t.find.unknown}</Text>;
  const column = (
    key: string,
    label: string,
    cell: (object: Schemas["ObjectSummary"]) => ReactNode,
    more: { align?: "end"; hideNarrow?: boolean } = {},
  ) => ({
    key,
    label,
    ...more,
    cell: (id: string) => {
      const object = known.get(id);
      return object === undefined ? unknown : cell(object);
    },
  });
  return (
    <>
      <Table
        caption={caption}
        captionHidden
        columns={[
          {
            key: "name",
            label: t.name.label,
            cell: (id: string) => {
              const { names = [], state = "" } = known.get(id) ?? {};
              return (
                <>
                  <KeyMark identifier={id} state={state} />
                  {names.length === 0 ? <Identifier>{id}</Identifier> : names.join(", ")}
                </>
              );
            },
          },
          column("type", t.find.type, ({ object_type: type }) => type),
          column("state", t.find.state, ({ state }) => <StatusBadge kind="state" name={state} />),
          column("algorithm", t.algorithm.label, ({ algorithm }) => algorithm, {
            hideNarrow: true,
          }),
          column("length", t.find.bits, ({ length }) => length, { align: "end", hideNarrow: true }),
          column("made", t.find.made, ({ initial_date: at }) => at && <Moment at={at} />, {
            hideNarrow: true,
          }),
        ]}
        rows={ids}
        rowKey={(id) => id}
        rowTo={(id) => `/objects/${encodeURIComponent(id)}`}
        rowActions={(id) => <CopyButton label={t.find.copy(id)} text={id} />}
      />
      {some && (error !== null || foot.more) && (
        <Inline>
          <Text muted>{error === null ? t.find.notYet : t.find.failed(say(error).text)}</Text>
          {foot.more && (
            <Button label={t.find.askNames} size="small" busy={foot.busy} onPress={foot.onMore} />
          )}
        </Inline>
      )}
    </>
  );
}
