import { Badge, Inline, Stack, StatusBadge, Table, Text } from "#ui";

import { inGroups } from "./groups";
import { useTexts } from "./texts";

interface OperationsProps {
  operations: readonly string[];
}

/** How much one may ask for, to be seen at once and compared: how many operations, and what they let it do. */
export function Reach({ operations }: OperationsProps) {
  const t = useTexts();
  if (operations.length === 0) return <StatusBadge tone="neutral" label={t.operations.nothing} />;
  const reached = inGroups(operations).filter(
    (it) => it.group !== "server" && it.operations.length > 0,
  );
  return (
    <Inline gap="tiny">
      <Text inline>{t.operations.count(operations.length)}</Text>
      {reached.map(({ group }) => (
        <Badge key={group} label={t.groups[group].label} />
      ))}
      {reached.length === 0 && (
        <Text inline muted>
          {t.operations.noObject}
        </Text>
      )}
    </Inline>
  );
}

/** Operations, by their names in KMIP. */
export function OperationNames({ operations }: OperationsProps) {
  return (
    <Inline gap="tiny">
      {operations.map((name) => (
        <Badge key={name} label={name} />
      ))}
    </Inline>
  );
}

/** Every operation one may ask for, by what it lets it do. What it may not do is there too, and has none. */
export function OperationsTable({ operations }: OperationsProps) {
  const t = useTexts();
  return (
    <Table
      caption={t.operations.table}
      captionHidden
      columns={[
        {
          key: "group",
          label: t.operations.group,
          cell: ({ group }) => (
            <Stack gap="none">
              <Text strong>{t.groups[group].label}</Text>
              <Text size="small" muted>
                {t.groups[group].what}
              </Text>
            </Stack>
          ),
        },
        {
          key: "names",
          label: t.operations.names,
          cell: (row) =>
            row.operations.length === 0 ? null : <OperationNames operations={row.operations} />,
        },
      ]}
      rows={inGroups(operations).filter((it) => it.group !== "other" || it.operations.length > 0)}
      rowKey={({ group }) => group}
    />
  );
}
