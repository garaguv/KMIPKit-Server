import { Code, Disclosure, Inline, KeyValueList, Stack, StatusBadge, Table, Text } from "#ui";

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
    <Stack gap="none">
      <Text>
        {reached.length === 0
          ? t.operations.noObject
          : inWords(reached.map(({ group }) => t.groups[group].label))}
      </Text>
      <Text size="small" muted>
        {t.operations.count(operations.length)}
      </Text>
    </Stack>
  );
}

/** "Read, take out, destroy". */
const inWords = (labels: readonly string[]) =>
  labels.map((it, at) => (at === 0 ? it : it.toLowerCase())).join(", ");

/** Operations, by their names in KMIP. */
export function OperationNames({ operations }: OperationsProps) {
  return (
    <Inline>
      {operations.map((name) => (
        <Code key={name} quiet>
          {name}
        </Code>
      ))}
    </Inline>
  );
}

/** Every operation one may ask for, by what it lets it do, and after them what it may not, which opens to say what that is. */
export function OperationsTable({ operations }: OperationsProps) {
  const t = useTexts();
  const groups = inGroups(operations);
  const without = groups.filter((it) => it.group !== "other" && it.operations.length === 0);
  return (
    <Stack gap="medium">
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
            cell: (row) => <OperationNames operations={row.operations} />,
          },
        ]}
        rows={groups.filter((it) => it.operations.length > 0)}
        rowKey={({ group }) => group}
      />
      {without.length > 0 && (
        <Disclosure
          title={t.operations.mayNot(
            inWords(without.map(({ group }) => t.groups[group].label)).toLowerCase(),
          )}
          description={t.operations.wouldLet}
        >
          <KeyValueList
            items={without.map(({ group }) => ({
              label: t.groups[group].label,
              value: t.groups[group].what,
            }))}
          />
        </Disclosure>
      )}
    </Stack>
  );
}
