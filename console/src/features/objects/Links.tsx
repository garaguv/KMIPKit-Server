import { EmptyState, Identifier, Inline, KeyMark, Stack, StatusBadge, Table, Text } from "#ui";

import type { ObjectDetail } from "./operations";
import { useTexts } from "./texts";

/** The objects that this one is tied to, by the names of the links in KMIP. */
export function Links({ links }: Pick<ObjectDetail, "links">) {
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
        columns={[
          { key: "type", label: t.link, cell: ({ type }) => type },
          {
            key: "id",
            label: t.object,
            cell: ({ id, exists }) => (
              <Inline gap="medium">
                <KeyMark identifier={id} />
                <Identifier to={exists ? `/objects/${encodeURIComponent(id)}` : undefined}>
                  {id}
                </Identifier>
                {!exists && <StatusBadge tone="warning" label={t.notThere} />}
              </Inline>
            ),
          },
        ]}
      />
    </Stack>
  );
}
