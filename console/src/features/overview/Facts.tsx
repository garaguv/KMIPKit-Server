import { type Schemas, useServer } from "#api";
import { Code, DataView, KeyValueList, Link, Moment, Section, Stack, StatusBadge, Text } from "#ui";

import { useTexts } from "./texts";

type Status = Schemas["Status"];

/** How what the server leans on is. */
export function StatusFacts({ status }: { status: Status }) {
  const t = useTexts();
  const { at, backend, comparison } = status;
  return (
    <Section title={t.now.title}>
      <KeyValueList
        aside
        items={[
          {
            label: t.now.backend,
            value: (
              <Stack gap="tiny">
                <StatusBadge kind="backend" name={backend.state} />
                <Link to="/backend">{t.mend.backend}</Link>
              </Stack>
            ),
          },
          {
            label: t.now.comparison,
            value: (
              <Stack gap="tiny">
                <Text>
                  {comparison.last === null
                    ? t.now.neverCompared
                    : t.now.found(comparison.last.found)}
                </Text>
                {comparison.last !== null && <Moment at={comparison.last.ended_at} />}
                <Link to="/comparison">{t.mend.keys}</Link>
              </Stack>
            ),
          },
          { label: t.now.asked, value: <Moment at={at} /> },
        ]}
      />
    </Section>
  );
}

/** What the server is. It does not change while it runs. */
export function ServerFacts() {
  const t = useTexts();
  const server = useServer();
  return (
    <Section title={t.server.title}>
      <DataView answer={server} what={t.server.what} empty="never">
        {({ product, node, addresses, kmip, in_lab }) => (
          <KeyValueList
            aside
            items={[
              ...(in_lab ? [{ label: t.server.lab, value: t.server.inLab }] : []),
              { label: t.server.product, value: `${product.name} ${product.version}` },
              { label: t.server.started, value: <Moment at={node.started_at} /> },
              { label: t.server.versions, value: kmip.versions.join(", ") },
              { label: t.server.kmip, value: <Code>{addresses.kmip}</Code> },
              {
                label: t.server.https,
                value: addresses.https && <Code>{addresses.https}</Code>,
              },
              { label: t.server.console, value: <Code>{addresses.console}</Code> },
              {
                label: t.server.metrics,
                value: addresses.metrics && <Code>{addresses.metrics}</Code>,
              },
              { label: t.server.vendor, value: product.vendor },
              { label: t.server.builtOn, value: <Text fromServer>{product.built_on}</Text> },
              { label: t.server.source, value: product.source },
            ]}
          />
        )}
      </DataView>
    </Section>
  );
}
