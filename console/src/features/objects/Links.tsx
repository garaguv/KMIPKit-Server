import { CopyButton, EmptyState, ObjectName, Stack, StatusBadge, Table, Text } from "#ui";
import { objectPath } from "#lib/tenant";

import type { ObjectDetail } from "./operations";
import { useTexts } from "./texts";

/** The objects that this one is tied to, by the names of the links in KMIP. They are of its tenant: nothing links two. */
export function Links({ links, tenant }: Pick<ObjectDetail, "links" | "tenant">) {
  const t = useTexts();
  if (links.length === 0) return <EmptyState {...t.noLinks} />;
  return (
    <Stack>
      <Text muted>{t.linksAre}</Text>
      <Table
        caption={t.linksAre}
        captionHidden
        rows={links}
        rowKey={({ type, id }) => `${type} ${id}`}
        rowTo={({ type, id, exists }) =>
          // A group and a credential are of their client, and have no page.
          exists && !/^(Group|Credential)Link$/.test(type) ? objectPath(id, tenant) : undefined
        }
        rowActions={({ id }) => <CopyButton label={t.copy(id)} text={id} />}
        columns={[
          { key: "id", label: t.object, cell: ({ id }) => <ObjectName id={id} /> },
          { key: "type", label: t.link, cell: ({ type }) => type },
          {
            key: "exists",
            label: t.state,
            cell: ({ exists }) =>
              exists ? t.isThere : <StatusBadge tone="warning" label={t.notThere} />,
          },
        ]}
      />
    </Stack>
  );
}
