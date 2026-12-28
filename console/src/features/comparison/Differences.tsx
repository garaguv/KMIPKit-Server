import type { ReactNode } from "react";

import { type Schemas, useStatus } from "#api";
import {
  Alert,
  Button,
  Code,
  Identifier,
  Prose,
  Section,
  Stack,
  Table,
  type TableColumn,
  Text,
} from "#ui";

import { useTexts } from "./texts";

type Difference = Schemas["Difference"];
type Kind = Difference["kind"];
type Of<Name extends Kind> = Extract<Difference, { kind: Name }>;

const toObject = (id: string) => (
  <Identifier to={`/objects/${encodeURIComponent(id)}`}>{id}</Identifier>
);

/** Each thing that is not the same in the catalogue and in the backend, by what it means and what to do. */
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
  const of = <Name extends Kind>(kind: Name) =>
    found.filter((it): it is Of<Name> => it.kind === kind);
  return (
    <Stack>
      {restored && found.length > 0 && (
        <Alert tone="info" title={t.afterRestore.title}>
          <Text>{t.afterRestore.what}</Text>
        </Alert>
      )}
      <Gone rows={of("gone")} />
      <Different rows={of("different")} />
      {/* Nothing is adopted in a catalogue that waits to be accepted. */}
      <Unknown rows={of("unknown")} onAdopt={restored ? undefined : onAdopt} />
      <Back rows={of("back")} />
      {leftOut > 0 && (
        <Alert tone="info" title={t.leftOut.title(leftOut)}>
          <Prose>{t.leftOut.what}</Prose>
        </Alert>
      )}
    </Stack>
  );
}

/** Those of one kind, with what they mean and what to do. Nothing, if there are none. */
function Group<Row>({
  kind,
  rows,
  columns,
  rowKey,
  rowActions,
}: {
  kind: Kind;
  rows: readonly Row[];
  columns: readonly TableColumn<Row>[];
  rowKey: (row: Row) => string;
  rowActions?: ((row: Row) => ReactNode) | undefined;
}) {
  const t = useTexts();
  if (rows.length === 0) return null;
  const { title, means, todo } = t.kinds[kind];
  return (
    <Section title={title} description={means} level={3}>
      <Stack gap="small">
        <Text>{todo}</Text>
        <Table
          caption={t.each(title)}
          captionHidden
          columns={columns}
          rows={rows}
          rowKey={rowKey}
          rowActions={rowActions}
        />
      </Stack>
    </Section>
  );
}

function Gone({ rows }: { rows: Of<"gone">[] }) {
  const t = useTexts();
  return (
    <Group
      kind="gone"
      rows={rows}
      rowKey={({ object }) => object}
      columns={[
        { key: "object", label: t.object, cell: ({ object }) => toObject(object) },
        {
          key: "noted",
          label: t.gone.noted,
          cell: ({ noted }) => (noted ? t.gone.isNoted : t.gone.isNot),
        },
      ]}
    />
  );
}

function Back({ rows }: { rows: Of<"back">[] }) {
  const t = useTexts();
  return (
    <Group
      kind="back"
      rows={rows}
      rowKey={({ object }) => object}
      columns={[{ key: "object", label: t.object, cell: ({ object }) => toObject(object) }]}
    />
  );
}

/** A row for each thing that is different in a key, because one may have several. */
function Different({ rows }: { rows: Of<"different">[] }) {
  const t = useTexts();
  const names: Partial<Record<string, string>> = t.different.names;
  const code = (value: string | null) => (value === null ? null : <Code>{value}</Code>);
  return (
    <Group
      kind="different"
      rows={rows.flatMap(({ object, what }) =>
        what.map((one, at) => ({ ...one, object, key: `${object} ${at}` })),
      )}
      rowKey={({ key }) => key}
      columns={[
        { key: "object", label: t.object, cell: ({ object }) => toObject(object) },
        {
          key: "what",
          label: t.different.what,
          // Without a name there is only what the server says.
          cell: ({ name, text }) =>
            name === null ? <Text fromServer>{text}</Text> : (names[name] ?? <Code>{name}</Code>),
        },
        { key: "here", label: t.different.here, cell: ({ here }) => code(here) },
        { key: "there", label: t.different.there, cell: ({ there }) => code(there) },
      ]}
    />
  );
}

function Unknown({
  rows,
  onAdopt,
}: {
  rows: Of<"unknown">[];
  onAdopt: ((key: string) => void) | undefined;
}) {
  const t = useTexts();
  return (
    <Group
      kind="unknown"
      rows={rows.map((row, at) => ({ ...row, key: `${at} ${row.backend_id ?? ""}` }))}
      rowKey={({ key }) => key}
      columns={[
        {
          key: "label",
          label: t.label,
          cell: ({ label }) => (label === null ? null : <Identifier>{label}</Identifier>),
        },
        {
          key: "id",
          label: t.unknown.id,
          cell: ({ backend_id: id }) => (id === null ? null : <Identifier>{id}</Identifier>),
        },
        {
          key: "what",
          label: t.unknown.what,
          cell: ({ class: name, algorithm, length, curve }) =>
            t.unknown.key(name, algorithm, length, curve),
        },
        {
          key: "state",
          label: t.unknown.state,
          hideNarrow: true,
          cell: ({ state }) => (state === null ? null : <Code>{state}</Code>),
        },
        {
          key: "leaves",
          label: t.unknown.leaves,
          hideNarrow: true,
          cell: ({ extractable }) => (extractable ? t.unknown.mayLeave : t.unknown.neverLeaves),
        },
        {
          key: "labelIsOf",
          label: t.unknown.labelIsOf,
          hideNarrow: true,
          cell: ({ label_is_of: whose }) => (whose === null ? null : t.unknown.whose[whose]),
        },
      ]}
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
  );
}
