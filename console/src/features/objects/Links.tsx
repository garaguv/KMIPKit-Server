import { EmptyState, Identifier, Section, StatusBadge, Table } from "#ui";

import type { ObjectDetail } from "./operations";
import { useTexts } from "./texts";

/** The objects that this one is tied to, by the names of the links in KMIP. */
export function Links({ links }: Pick<ObjectDetail, "links">) {
  const t = useTexts();
  return (
    <Section title={t.links} description={t.linksAre}>
      {links.length === 0 ? (
        <EmptyState title={t.noLinks.title} description={t.noLinks.description} />
      ) : (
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
                <Identifier to={exists ? `/objects/${encodeURIComponent(id)}` : undefined}>
                  {id}
                </Identifier>
              ),
            },
            {
              key: "exists",
              label: t.isThere,
              cell: ({ exists }) => (
                <StatusBadge
                  tone={exists ? "success" : "warning"}
                  label={exists ? t.there : t.notThere}
                />
              ),
            },
          ]}
        />
      )}
    </Section>
  );
}
