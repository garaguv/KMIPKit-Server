import { useState } from "react";

import { kmipText, type KmipValue, type KmipValues } from "#lib/kmip";
import { type Failure, useNamed } from "#i18n";
import { useSendKmip } from "#api";
import {
  Arrival,
  Checkbox,
  DateTimeInput,
  Disclosure,
  EmptyState,
  Form,
  Identifier,
  Link,
  ListFoot,
  NumberInput,
  Section,
  Select,
  Stack,
  Table,
  TextInput,
} from "#ui";

import { Described, type Description, type Kmip, KmipPage, Tag } from "./KmipPage";
import { said } from "./newObject";
import { UsesInput } from "./NewObjectFields";
import { useTexts } from "./texts";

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

const nothing = {
  name: "",
  type: "",
  state: "",
  algorithm: "",
  length: undefined as number | undefined,
  uses: [] as readonly string[],
  from: undefined as string | undefined,
  to: undefined as string | undefined,
  destroyed: false,
};

/** The search as KMIP asks for it. */
function searchOf({ destroyed, ...sought }: typeof nothing): KmipValues {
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

interface Found {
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
  const [sought, setSought] = useState(nothing);
  const [found, setFound] = useState<Found>();
  const [next, setNext] = useState<{ busy: boolean; error?: Failure }>({ busy: false });
  const change = (part: Partial<typeof nothing>) => {
    setSought({ ...sought, ...part });
  };
  const { ObjectType = [], State = [], CryptographicAlgorithm = [] } = description.enumerations;
  const limit = Math.min(aPage, kmip.limits.items_of_a_search);

  /** Asks for the objects after those there are. */
  async function look(search: KmipValues, before: readonly string[]) {
    const { values } = await send("Locate", {
      MaximumItems: limit,
      OffsetItems: before.length === 0 ? undefined : before.length,
      ...search,
    });
    const page = listOf(values.UniqueIdentifier).map(kmipText);
    const { LocatedItems: all } = values;
    const count = typeof all === "number" ? all : undefined;
    // One that was made meanwhile moves the others by one place.
    const ids = [...new Set([...before, ...page])];
    const more =
      page.length > 0 &&
      (count === undefined ? page.length === limit : before.length + page.length < count);
    setFound({ search, ids, count, more });
  }

  async function goOn({ search, ids }: Found) {
    setNext({ busy: true });
    try {
      await look(search, ids);
      setNext({ busy: false });
    } catch (error) {
      setNext({ busy: false, error: error as Failure });
    }
  }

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
          await look(searchOf(sought), []);
        }}
      >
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
        <Disclosure title={t.find.more} description={t.find.moreOf}>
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
          <UsesInput
            description={description}
            among={description.masks.CryptographicUsageMask ?? []}
            optional
            value={sought.uses}
            onChange={(uses) => {
              change({ uses });
            }}
          />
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
                <Table
                  caption={t.find.ofTheClient(kmip.client)}
                  captionHidden
                  columns={[
                    {
                      key: "id",
                      label: t.find.id,
                      cell: (id: string) => <Identifier>{id}</Identifier>,
                    },
                  ]}
                  rows={found.ids}
                  rowKey={(id) => id}
                  rowTo={(id) => `/objects/${encodeURIComponent(id)}`}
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
