import { type Schemas, useNodes, useStatus } from "#api";
import {
  Alert,
  Badge,
  Code,
  DataView,
  Inline,
  Moment,
  PageHeader,
  RefreshButton,
  Stack,
  StatusBadge,
  Table,
  Text,
} from "#ui";

import { useTexts } from "./texts";

type Status = Schemas["Status"];

const how = ({ can_serve, degraded }: Status) => {
  if (!can_serve) return "not_serving";
  return degraded.length > 0 ? "degraded" : "serving";
};

export function NodesScreen() {
  const t = useTexts();
  const nodes = useNodes();
  const { data: status, error } = useStatus();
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
          <Stack>
            {items.length > 1 && (
              <Alert tone="info" title={t.several.title}>
                <Text>{t.several.description}</Text>
              </Alert>
            )}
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
                {
                  key: "how",
                  label: t.how,
                  cell: ({ id }) => {
                    if (id !== here) return <Text muted>{t.itsConsole}</Text>;
                    // What it said before is not how it is now.
                    if (error !== null || status === undefined) return <Text>{t.unknown}</Text>;
                    return <StatusBadge kind="node" name={how(status)} />;
                  },
                },
              ]}
              rows={items}
              rowKey={({ id }) => id}
            />
            <Text size="small" muted>
              {t.counted}
            </Text>
          </Stack>
        )}
      </DataView>
    </>
  );
}
