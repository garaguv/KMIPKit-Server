import type { Schemas } from "#api";
import { defaultTenant } from "#lib/tenant";
import { Alert, Button, Inline, Link, Section, Text } from "#ui";

import { AttributeValue } from "./AttributeValue";
import { attribute, isOf, type ObjectDetail, usable, usesOf } from "./operations";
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
  const { id, owner, state, tenant } = object;
  const all = usesOf(object).map(({ operation }) => operation);
  const isOurs = isOf(object, kmip);
  // Of an object of another client the server refuses them all, and no other reason matters.
  const can = isOurs ? usable(object, kmip) : [];
  const cannot = isOurs ? all.filter((operation) => !can.includes(operation)) : [];
  const notForClient = cannot.filter((operation) => !kmip.operations.includes(operation));
  const notNow = cannot.filter((operation) => kmip.operations.includes(operation));
  return (
    <>
      {all.length === 0 ? (
        <Text muted>{t.uses.none}</Text>
      ) : (
        <Inline>
          {all.map((operation) =>
            can.includes(operation) ? (
              <Link
                key={operation}
                asButton
                to={`/kmip/use/${operation}?object=${encodeURIComponent(id)}`}
              >
                {operation}
              </Link>
            ) : (
              <Button key={operation} label={operation} disabled />
            ),
          )}
        </Inline>
      )}
      {/* KMIP is asked as who is signed in (decision 0103). */}
      {!isOurs &&
        (tenant === defaultTenant ? (
          <Alert tone="warning" title={t.notTheirs.title(owner)}>
            <Text>{t.notTheirs.description(kmip.client)}</Text>
          </Alert>
        ) : (
          <Alert tone="warning" title={t.otherTenant.title(tenant)}>
            <Text>{t.otherTenant.description(kmip.client)}</Text>
          </Alert>
        ))}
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
