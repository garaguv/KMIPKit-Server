import type { Schemas } from "#api";
import { Inline, Link, Section, Text } from "#ui";

import { AttributeValue } from "./AttributeValue";
import { NotTheirs } from "./ObjectActions";
import { attribute, type ObjectDetail, usable, usesOf } from "./operations";
import { useTexts } from "./texts";

export interface UsesProps {
  object: ObjectDetail;
  /** What who is here may ask for. Without it the uses are only read. */
  kmip: Schemas["Kmip"] | undefined;
}

/** What the object may be used for: the way to the screen of each use, and why the others cannot be. */
export function Uses({ object, kmip }: UsesProps) {
  const t = useTexts();
  const mask = attribute(object, "CryptographicUsageMask");
  return (
    <Section title={t.uses.title}>
      {kmip !== undefined ? (
        <UsesByKmip object={object} kmip={kmip} />
      ) : mask === undefined || mask === "" ? (
        <Text muted>{t.uses.noMask}</Text>
      ) : (
        <AttributeValue
          item={{ tag: "CryptographicUsageMask", type: "Integer", value: mask }}
          secrets={new Set()}
        />
      )}
    </Section>
  );
}

function UsesByKmip({ object, kmip }: { object: ObjectDetail; kmip: Schemas["Kmip"] }) {
  const t = useTexts();
  const { id, state } = object;
  const can = usable(object, kmip);
  const cannot = usesOf(object)
    .map(({ operation }) => operation)
    .filter((operation) => !can.includes(operation));
  const notForClient = cannot.filter((operation) => !kmip.operations.includes(operation));
  const notNow = cannot.filter((operation) => kmip.operations.includes(operation));
  return (
    <>
      <NotTheirs object={object} client={kmip.client} />
      {can.length > 0 && (
        <Inline>
          {can.map((operation) => (
            <Link
              key={operation}
              asButton
              to={`/kmip/use/${operation}?object=${encodeURIComponent(id)}`}
            >
              {operation}
            </Link>
          ))}
        </Inline>
      )}
      {can.length === 0 && cannot.length === 0 && <Text muted>{t.uses.none}</Text>}
      {can.length > 0 && state !== "Active" && <Text muted>{t.uses.onlySome}</Text>}
      {notNow.length > 0 && (
        <Text muted>
          {state === "PreActive"
            ? t.uses.notYet(notNow.join(", "))
            : state === "Deactivated" || state === "Compromised"
              ? t.uses.noMore(notNow.join(", "))
              : t.uses.destroyed}
        </Text>
      )}
      {notForClient.length > 0 && (
        <Text muted>{t.uses.notForClient(kmip.client, notForClient.join(", "))}</Text>
      )}
    </>
  );
}
