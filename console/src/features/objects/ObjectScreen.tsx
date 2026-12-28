import { useParams, useSearchParams } from "react-router";

import { type Schemas, useDescribeKmip, useKmip, useMay, useObject } from "#api";
import { kmipSecrets } from "#lib/kmip";
import { useFormats } from "#i18n";
import {
  Alert,
  type Answer,
  Breadcrumbs,
  DataView,
  Identifier,
  Inline,
  KeyValueList,
  Link,
  Moment,
  PageHeader,
  RefreshButton,
  Section,
  Stack,
  StatusBadge,
  Tabs,
  Text,
} from "#ui";

import { Attributes } from "./Attributes";
import { Links } from "./Links";
import { NotTheirs, ObjectActions } from "./ObjectActions";
import { type ObjectDetail, usable } from "./operations";
import { useTexts } from "./texts";
import { Trail } from "./Trail";

/** One object. Who may ask for operations of KMIP does them from here. */
export function ObjectScreen() {
  const { id = "" } = useParams();
  const Screen = useMay("kmip") ? WithKmip : OneObject;
  // From an object one goes to another by its links, and nothing of the first is of the second.
  return <Screen key={id} id={id} />;
}

interface Asks {
  kmip: Answer<Schemas["Kmip"]>;
  description: Answer<Schemas["KmipDescription"]>;
}

function WithKmip({ id }: { id: string }) {
  const kmip = useKmip();
  const description = useDescribeKmip();
  return <OneObject id={id} asks={{ kmip, description }} />;
}

/** What KMIP calls a secret and an attribute may have: for who may not ask for its description, or while it comes. */
const secretsOfAttributes: ReadonlySet<string> = new Set(["InputKeyMaterial", "Random"]);

const parts = ["attributes", "links", "trail"] as const;

function OneObject({ id, asks }: { id: string; asks?: Asks }) {
  const t = useTexts();
  const object = useObject(id);
  const [address, setAddress] = useSearchParams();
  const name = object.data?.names[0] ?? id;
  const kmip = asks?.kmip.data;
  const description = asks?.description.data;
  const offers =
    kmip === undefined || description === undefined ? undefined : { kmip, description };
  const secrets = description === undefined ? secretsOfAttributes : kmipSecrets(description);
  // What is still to come of KMIP, or did not: without it nothing is offered.
  const waits: Answer<unknown> | undefined = [asks?.kmip, asks?.description].find(
    (it) => it !== undefined && (it.data === undefined || it.error !== null),
  );

  return (
    <>
      <Breadcrumbs items={[{ label: t.title, to: "/objects" }]} here={name} />
      <PageHeader
        title={name}
        description={t.one}
        actions={
          <>
            <RefreshButton answer={object} />
            {object.data !== undefined && offers !== undefined && (
              <ObjectActions object={object.data} {...offers} />
            )}
          </>
        }
      />
      <DataView answer={object} what={t.theObject} empty="never">
        {(it) => (
          <Stack>
            {waits !== undefined && (
              <DataView answer={waits} what={t.whatCanBeDone} empty="never">
                {() => null}
              </DataView>
            )}
            {kmip !== undefined && <NotTheirs object={it} client={kmip.client} />}
            <Notes object={it} />
            <AtAGlance object={it} />
            {kmip !== undefined && <Uses id={id} operations={usable(it, kmip)} />}
            {it.state === "Active" && kmip?.operations.includes("Destroy") === true && (
              <Text muted>{t.destroyLater}</Text>
            )}
            <Tabs
              label={t.parts}
              value={parts.find((part) => part === address.get("part")) ?? "attributes"}
              onChange={(part) => {
                setAddress(
                  (now) => {
                    const next = new URLSearchParams(now);
                    next.set("part", part);
                    return next;
                  },
                  { replace: true },
                );
              }}
              tabs={[
                {
                  value: "attributes",
                  label: t.attributes,
                  content: <Attributes object={it} secrets={secrets} offers={offers} />,
                },
                { value: "links", label: t.links, content: <Links links={it.links} /> },
                { value: "trail", label: t.trail, content: <Trail id={it.id} /> },
              ]}
            />
          </Stack>
        )}
      </DataView>
    </>
  );
}

/** The ways to the screens where a key is used, which have it chosen. */
function Uses({ id, operations }: { id: string; operations: readonly string[] }) {
  const t = useTexts();
  if (operations.length === 0) return null;
  return (
    <Inline gap="medium">
      <Text inline>{t.use}</Text>
      {operations.map((operation) => (
        <Link key={operation} to={`/kmip/use/${operation}?object=${encodeURIComponent(id)}`}>
          {operation}
        </Link>
      ))}
    </Inline>
  );
}

/** What is out of the ordinary in it. */
function Notes({ object: { half_done, key_gone } }: { object: ObjectDetail }) {
  const t = useTexts();
  return (
    <>
      {half_done !== null && (
        <Alert
          tone="warning"
          title={t.halfDone.title(half_done.kind)}
          actions={<Link to="/journal">{t.halfDone.journal}</Link>}
        >
          <Text>{t.halfDone.description}</Text>
          {half_done.last_error !== null && <Text fromServer>{half_done.last_error}</Text>}
        </Alert>
      )}
      {key_gone && (
        <Alert
          tone="danger"
          title={t.keyGone.title}
          actions={<Link to="/comparison">{t.keyGone.comparison}</Link>}
        >
          <Text>{t.keyGone.description}</Text>
        </Alert>
      )}
    </>
  );
}

function AtAGlance({ object }: { object: ObjectDetail }) {
  const t = useTexts();
  const { number } = useFormats();
  return (
    <Section title={t.glance}>
      <KeyValueList
        items={[
          { label: t.state, value: <StatusBadge kind="state" name={object.state} /> },
          { label: t.type, value: object.object_type },
          { label: t.algorithm, value: object.algorithm },
          { label: t.bits, value: object.length },
          { label: t.names, value: object.names.length === 0 ? null : object.names.join(", ") },
          {
            label: t.owner,
            value: <Link to={`/clients/${encodeURIComponent(object.owner)}`}>{object.owner}</Link>,
          },
          { label: t.identifier, value: <Identifier>{object.id}</Identifier> },
          { label: t.made, value: object.initial_date && <Moment at={object.initial_date} /> },
          { label: t.version, value: number(object.version) },
          { label: t.keyClass, value: object.key?.class ?? t.noKey },
          ...(object.key === null
            ? []
            : [{ label: t.keyLabel, value: <Identifier>{object.key.label}</Identifier> }]),
        ]}
      />
    </Section>
  );
}
