import { useEffect, useEffectEvent, useState } from "react";
import { useSearchParams } from "react-router";

import { kmipText, type KmipValue, type KmipValues } from "#lib/kmip";
import { isInstant } from "#lib/dates";
import { type Failure, useFailureText, useNamed } from "#i18n";
import { type Filters, type KmipAnswer, type Schemas, useObjects, useSendKmip } from "#api";
import {
  Alert,
  Arrival,
  Button,
  Checkbox,
  DateTimeInput,
  Disclosure,
  EmptyState,
  Form,
  Grid,
  Inline,
  Link,
  ListFoot,
  NotTaken,
  NumberInput,
  ObjectTable,
  Section,
  Select,
  Skeleton,
  Stack,
  Text,
  TextInput,
} from "#ui";

import { Fate } from "./Fate";
import { Described, type Description, type Kmip, KmipPage, Tag } from "./KmipPage";
import { said } from "./newObject";
import { UsesInput } from "./NewObjectFields";
import { useTexts } from "./texts";
import { useOperation } from "./useOperation";
import { isOfTheClient } from "./uses";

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
const isLength = (text: string) => /^\d{1,9}$/.test(text);
/** What a parameter of the address may be, by the names that the server gives. */
const takenOf = ({ enumerations, masks }: Description) => ({
  type: enumerations.ObjectType ?? [],
  state: enumerations.State ?? [],
  algorithm: enumerations.CryptographicAlgorithm ?? [],
  length: isLength,
  uses: (text: string) =>
    text.split("|").every((it) => masks.CryptographicUsageMask?.includes(it) === true),
  from: isInstant,
  to: isInstant,
  destroyed: ["true"],
});
function soughtIn(address: URLSearchParams, description: Description): Sought {
  const taken = takenOf(description);
  const text = (name: string) => address.get(name) ?? "";
  const among = (name: "type" | "state" | "algorithm") =>
    taken[name].includes(text(name)) ? text(name) : "";
  return {
    name: text("name"),
    type: among("type"),
    state: among("state"),
    algorithm: among("algorithm"),
    length: isLength(text("length")) ? Number(text("length")) : undefined,
    uses: taken.uses(text("uses")) ? text("uses").split("|") : [],
    from: isInstant(text("from")) ? text("from") : undefined,
    to: isInstant(text("to")) ? text("to") : undefined,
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
  const [sought, setSought] = useState(() => soughtIn(address, description));
  // Each search is a line of the audit trail: one that the address brings is written in the form, and waits to be asked for.
  const [isBack, setIsBack] = useState(() => Object.keys(addressOf(sought)).length > 0);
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
      <NotTaken takes={takenOf(description)} />
      {isBack && (
        <Alert tone="info" title={t.find.back.title}>
          <Text>{t.find.back.what}</Text>
        </Alert>
      )}
      <Form
        submitLabel={isBack ? t.find.back.again : t.find.submit}
        onSubmit={async () => {
          setIsBack(false);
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
              from={sought.from}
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
                  isElsewhere={isOfTheClient(found.like.object_type ?? "")}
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
  /** What was looked for is of the client, as a user or a group, and the console does not list it. */
  isElsewhere: boolean;
}

/** How many pages of the list are asked for by themselves, for the names of one page of what was found. */
const pagesForNames = 5;

/**
 * What was found, as in the list of the objects. KMIP gives the identifiers alone: the rest is what the console says of
 * those that are like that, and one that it does not have yet is known by its identifier.
 */
function Results({ caption, ids, like, isElsewhere }: ResultsProps) {
  const t = useTexts();
  const say = useFailureText();
  const { data, error, foot } = useObjects(isElsewhere ? null : like);
  const known = new Map(data?.items.map((it) => [it.id, it]));
  const some = !isElsewhere && ids.some((id) => !known.has(id));
  // The list has others that a Locate leaves out, as those that were destroyed: the names may be behind them.
  const asks =
    some &&
    foot.more &&
    !foot.busy &&
    foot.error === null &&
    (data?.pages.length ?? 0) < pagesForNames * Math.ceil(ids.length / aPage);
  const { onMore } = foot;
  const ask = useEffectEvent(onMore);
  useEffect(() => {
    if (asks) ask();
  }, [asks, data?.pages.length]);
  if (!isElsewhere && data === undefined && error === null)
    return (
      <>
        <Skeleton shape="table" />
        <Text muted>{t.find.names}</Text>
      </>
    );
  // With the list whole, what it does not have is no object of those that have a page.
  const isWhole = isElsewhere || (data?.whole === true && error === null);
  return (
    <>
      <ObjectTable
        caption={caption}
        ofOneOwner
        objects={ids.map((id) => ({
          id,
          known: known.get(id),
          isElsewhere: isWhole && !known.has(id),
        }))}
      />
      {some && !foot.busy && (error !== null || foot.more) && (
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
