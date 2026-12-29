import { type Schemas, useNodes, useStatus } from "#api";
import {
  Alert,
  Badge,
  Code,
  DataView,
  Inline,
  Link,
  Moment,
  PageHeader,
  RefreshButton,
  Stack,
  Table,
  Text,
} from "#ui";

import { useTexts } from "./texts";

const tones = {
  serving: "success",
  degraded: "warning",
  not_serving: "danger",
  unknown: "info",
} as const;

const how = ({ can_serve, degraded }: Schemas["Status"]) => {
  if (!can_serve) return "not_serving";
  return degraded.length > 0 ? "degraded" : "serving";
};

/** How this node is, which is the only one that this page knows of, and which others there are. */
export function NodesScreen() {
  const t = useTexts();
  const nodes = useNodes();
  const { data: status, error } = useStatus();
  // What it said before is not how it is now.
  const now = error !== null || status === undefined ? "unknown" : how(status);
  return (
    <>
      <PageHeader
        title={t.title}
        description={t.description}
        actions={<RefreshButton answer={nodes} />}
      />
      <DataView
        answer={nodes}
        what={t.nodes}
        skeleton="table"
        empty={{
          when: ({ items }) => items.length === 0,
          title: t.none.title,
          description: t.none.description,
        }}
      >
        {({ this: here, items }) => (
          <Stack gap="vast">
            <Alert
              lead
              tone={tones[now]}
              title={t.how[now]}
              actions={(now === "degraded" || now === "not_serving") && <Link to="/">{t.why}</Link>}
            >
              <Text>{items.length > 1 ? t.others(items.length - 1) : t.alone}</Text>
            </Alert>
            {items.length > 1 && (
              <Alert tone="info" title={t.several.title}>
                <Text>{t.several.description}</Text>
              </Alert>
            )}
            <Stack gap="small">
              <Table
                caption={t.title}
                captionHidden
                columns={[
                  {
                    key: "node",
                    label: t.node,
                    cell: ({ id }) => (
                      <Inline>
                        <Code>{id}</Code>
                        {id === here && <Badge label={t.here} tone="accent" />}
                      </Inline>
                    ),
                  },
                  {
                    key: "address",
                    label: t.address,
                    cell: ({ address }) => (address === null ? t.socket : <Code>{address}</Code>),
                  },
                  { key: "since", label: t.since, cell: ({ since }) => <Moment at={since} /> },
                ]}
                rows={items.toSorted(
                  (one, other) => Number(other.id === here) - Number(one.id === here),
                )}
                rowKey={({ id }) => id}
              />
              <Text size="small" muted>
                {t.counted}
              </Text>
            </Stack>
          </Stack>
        )}
      </DataView>
    </>
  );
}
