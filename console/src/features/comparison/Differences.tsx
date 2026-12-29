import type { ReactNode } from "react";

import { type Schemas, useStatus, useTenants } from "#api";
import { objectPath } from "#lib/tenant";
import {
  Alert,
  Button,
  CopyButton,
  Identifier,
  KeyValueList,
  ObjectName,
  Prose,
  Section,
  Stack,
  StatusBadge,
  Table,
  Text,
} from "#ui";

import { useTexts } from "./texts";

type Difference = Schemas["Difference"];
type Unknown = Extract<Difference, { kind: "unknown" }>;
type OfObject = Exclude<Difference, Unknown>;

/** The worst first, with the tone of each. */
const tones = { gone: "danger", different: "warning", back: "info" } as const;
const kinds = Object.keys(tones) as (keyof typeof tones)[];

/** Each thing that is not the same in the catalogue and in the backend, with what is wrong and what to do. */
export function Differences({
  found,
  leftOut,
  onAdopt,
}: {
  found: readonly Difference[];
  leftOut: number;
  /** Chooses a key of the backend to make an object of it. Without it, it is not offered. */
  onAdopt: ((key: string) => void) | undefined;
}) {
  const t = useTexts();
  const restored = (useStatus().data?.restored ?? null) !== null;
  return (
    <Stack gap="vast">
      {restored && found.length > 0 && (
        <Alert tone="info" title={t.afterRestore.title}>
          <Text>{t.afterRestore.what}</Text>
        </Alert>
      )}
      <Objects
        rows={kinds.flatMap((kind) =>
          found.filter((it): it is OfObject => it.kind !== "unknown" && it.kind === kind),
        )}
      />
      {/* Nothing is adopted in a catalogue that waits to be accepted. */}
      <Keys
        rows={found.filter((it) => it.kind === "unknown")}
        onAdopt={restored ? undefined : onAdopt}
      />
      {leftOut > 0 && (
        <Alert tone="info" title={t.leftOut.title(leftOut)}>
          <Prose>{t.leftOut.what}</Prose>
        </Alert>
      )}
    </Stack>
  );
}

/** The objects whose key is not as the catalogue says. */
function Objects({ rows }: { rows: readonly OfObject[] }) {
  const t = useTexts();
  const tenants = useTenants();
  if (rows.length === 0) return null;
  const has = (kind: OfObject["kind"]) => rows.some((it) => it.kind === kind);
  return (
    <Section title={t.objects.title} level={3}>
      <Table
        caption={t.each(t.objects.title)}
        captionHidden
        columns={[
          {
            key: "object",
            label: t.object,
            cell: ({ object, tenant }) => <ObjectName id={object} tenant={tenants.of(tenant)} />,
          },
          {
            key: "wrong",
            label: t.objects.wrong,
            cell: (row) => (
              <Stack gap="tiny">
                <StatusBadge tone={tones[row.kind]} label={t.kinds[row.kind].title} />
                <Wrong of={row} />
              </Stack>
            ),
          },
          { key: "todo", label: t.objects.todo, cell: ({ kind }) => t.kinds[kind].todo },
        ]}
        rows={rows}
        rowKey={({ kind, tenant, object }) => `${kind} ${tenant} ${object}`}
        rowTo={({ object, tenant }) => objectPath(object, tenant)}
        rowActions={({ object }) => <CopyButton label={t.objects.copy(object)} text={object} />}
      />
      {(has("gone") || has("different")) && (
        <KeyValueList
          items={(["gone", "different"] as const).filter(has).map((kind) => ({
            label: t.meanwhile[kind].while,
            value: <Prose>{t.meanwhile[kind].what}</Prose>,
          }))}
        />
      )}
    </Section>
  );
}

/** What is wrong with one, besides its kind. One that is different may be so in several things. */
function Wrong({ of }: { of: OfObject }): ReactNode {
  const t = useTexts();
  if (of.kind === "gone") return <Text>{of.noted ? t.gone.isNoted : t.gone.isNot}</Text>;
  if (of.kind === "back") return <Text>{t.back}</Text>;
  const names: Partial<Record<string, string>> = t.different.names;
  return of.what.map(({ name, here, there, text }) =>
    // Without a name there is only what the server says.
    name === null ? (
      <Text key={text} fromServer>
        {text}
      </Text>
    ) : (
      <Text key={text}>{t.different.says(names[name] ?? name, here, there)}</Text>
    ),
  );
}

/** The keys of the backend that no object has. They are no objects: they have no mark. */
function Keys({
  rows,
  onAdopt,
}: {
  rows: readonly Unknown[];
  onAdopt: ((key: string) => void) | undefined;
}) {
  const t = useTexts();
  if (rows.length === 0) return null;
  return (
    <Section title={t.unknown.title} description={t.unknown.means} level={3}>
      <Text>{t.unknown.todo}</Text>
      <Table
        caption={t.each(t.unknown.title)}
        captionHidden
        columns={[
          {
            key: "key",
            label: t.unknown.one,
            cell: ({ label, backend_id: id }) => (
              <KeyValueList
                aside
                items={[
                  { label: t.label, value: label && <Identifier>{label}</Identifier> },
                  { label: t.unknown.id, value: id && <Identifier>{id}</Identifier> },
                ]}
              />
            ),
          },
          {
            key: "what",
            label: t.unknown.what,
            cell: ({ class: name, algorithm, length, curve, state, extractable, label_is_of }) => (
              <Stack gap="none">
                <Text>{t.unknown.key(name, algorithm, length, curve)}</Text>
                <Text size="small" muted>
                  {extractable ? t.unknown.mayLeave : t.unknown.neverLeaves}
                </Text>
                {state !== null && (
                  <Text size="small" muted>
                    {t.unknown.state(state)}
                  </Text>
                )}
                {label_is_of !== null && (
                  <Text size="small" muted>
                    {t.unknown.whose[label_is_of]}
                  </Text>
                )}
              </Stack>
            ),
          },
        ]}
        rows={rows.map((row, at) => ({ ...row, key: `${at} ${row.backend_id ?? ""}` }))}
        rowKey={({ key }) => key}
        rowActions={
          onAdopt &&
          (({ backend_id: id, label }) => {
            const key = id ?? label;
            if (key === null) return null;
            return (
              <Button
                label={t.unknown.adopt}
                size="small"
                onPress={() => {
                  onAdopt(key);
                }}
              />
            );
          })
        }
      />
    </Section>
  );
}
