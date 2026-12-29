import { useParams, useSearchParams } from "react-router";

import { type Schemas, useDescribeKmip, useKmip, useMay, useObject, useTenants } from "#api";
import { cipherOf } from "#lib/cipher";
import { kmipSecrets } from "#lib/kmip";
import { defaultTenant } from "#lib/tenant";
import { useFormats } from "#i18n";
import {
  Alert,
  type Answer,
  Breadcrumbs,
  DataView,
  Identifier,
  Inline,
  KeyMark,
  KeyValueList,
  Link,
  Name,
  NotTaken,
  PageHeader,
  RefreshButton,
  Section,
  Split,
  Stack,
  StatusBadge,
  Tabs,
  TenantName,
  Text,
} from "#ui";

import { Attributes } from "./Attributes";
import { Life } from "./Life";
import { Links } from "./Links";
import { ObjectActions } from "./ObjectActions";
import type { ObjectDetail } from "./operations";
import { useTexts } from "./texts";
import { Trail } from "./Trail";
import { Uses } from "./Uses";

/** One object. Who may ask for operations of KMIP does them from here. */
export function ObjectScreen() {
  const { id = "" } = useParams();
  const [address] = useSearchParams();
  const tenant = address.get("tenant") ?? defaultTenant;
  const Screen = useMay("kmip") ? WithKmip : OneObject;
  // From an object one goes to another by its links, and nothing of the first is of the second.
  return <Screen key={`${tenant} ${id}`} {...{ id, tenant }} />;
}

/** Two tenants may have an object with the same identifier. */
interface Which {
  id: string;
  tenant: string;
}

interface Asks {
  kmip: Answer<Schemas["Kmip"]>;
  description: Answer<Schemas["KmipDescription"]>;
}

function WithKmip(which: Which) {
  const kmip = useKmip();
  const description = useDescribeKmip();
  return <OneObject {...which} asks={{ kmip, description }} />;
}

/** What KMIP calls a secret and an attribute may have: for who may not ask for its description, or while it comes. */
const secretsOfAttributes: ReadonlySet<string> = new Set(["InputKeyMaterial", "Random"]);

const parts = ["attributes", "links", "trail"] as const;

function OneObject({ id, tenant, asks }: Which & { asks?: Asks }) {
  const t = useTexts();
  const object = useObject(id, tenant);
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
        description={object.data && whatItIs(object.data)}
        facts={object.data && <Whose object={object.data} />}
        mark={<KeyMark identifier={id} state={object.data?.state} size="large" />}
        status={object.data && <StatusBadge kind="state" name={object.data.state} />}
        actions={
          <>
            <RefreshButton answer={object} />
            {object.data !== undefined && offers !== undefined && (
              <ObjectActions object={object.data} {...offers} />
            )}
          </>
        }
      />
      <NotTaken takes={{ part: parts }} />
      <DataView answer={object} what={t.theObject} empty="never">
        {(it) => (
          <Stack gap="vast">
            <Life object={it} />
            <Notes object={it} />
            {/* The parts are long, so what is beside is seen before them in any window. */}
            <Split
              aside={<Facts object={it} />}
              after={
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
                    {
                      value: "links",
                      label: t.links,
                      content: <Links links={it.links} tenant={it.tenant} />,
                    },
                    {
                      value: "trail",
                      label: t.trail,
                      content: <Trail id={it.id} tenant={it.tenant} />,
                    },
                  ]}
                />
              }
            >
              {waits !== undefined && (
                <DataView answer={waits} what={t.whatCanBeDone} empty="never">
                  {() => null}
                </DataView>
              )}
              {(asks === undefined || kmip !== undefined) && <Uses object={it} kmip={kmip} />}
            </Split>
          </Stack>
        )}
      </DataView>
    </>
  );
}

/** Its type and its cipher, by the names of KMIP: "SymmetricKey, AES 256". */
const whatItIs = (object: ObjectDetail) =>
  [object.object_type, cipherOf(object)].filter((it) => it !== null).join(", ");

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

/** Whose it is and its identifier, which are what one comes with: in its head, in any window. */
function Whose({ object: { id, owner, tenant } }: { object: ObjectDetail }) {
  const t = useTexts();
  const tenants = useTenants();
  return (
    <Inline gap="large">
      <Inline gap="tiny">
        <Text inline muted>
          {t.of}
        </Text>
        <Link to={`/clients/${encodeURIComponent(owner)}`}>
          <Name>{owner}</Name>
        </Link>
      </Inline>
      <TenantName>{tenants.of(tenant)}</TenantName>
      <Identifier>{id}</Identifier>
    </Inline>
  );
}

/** Its other names, and what its key is in the backend. What it is, whose, and its dates are over it. */
function Facts({ object }: { object: ObjectDetail }) {
  const t = useTexts();
  const { number } = useFormats();
  const { key, names } = object;
  return (
    <Section title={t.glance}>
      <KeyValueList
        aside
        items={[
          // One alone is the title.
          ...(names.length === 1
            ? []
            : [
                {
                  label: t.names,
                  value: names.length === 0 ? null : <Name whole>{names.join(", ")}</Name>,
                },
              ]),
          { label: t.version, value: number(object.version) },
          { label: t.keyClass, value: key?.class ?? t.noKey },
          ...(key === null
            ? []
            : [{ label: t.keyLabel, value: <Identifier>{key.label}</Identifier> }]),
        ]}
      />
    </Section>
  );
}
