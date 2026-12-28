import { useServer, useStatus } from "#api";
import { Code, DataView, KeyValueList, Moment, PageHeader, Section, Stack, Text } from "#ui";

import { Health } from "./Health";
import { useTexts } from "./texts";
import { Wrong } from "./Wrong";

export function OverviewScreen() {
  const t = useTexts();
  const status = useStatus();
  const server = useServer();
  return (
    <>
      <PageHeader title={t.title} description={t.description} />
      <DataView answer={status} what={t.status} empty="never">
        {(now) => (
          <Stack>
            <Wrong status={now} />
            <Health status={now} />
          </Stack>
        )}
      </DataView>
      <Section title={t.server.title}>
        <DataView answer={server} what={t.server.what} empty="never">
          {({ product, node, addresses, kmip }) => (
            <KeyValueList
              items={[
                { label: t.server.product, value: product.name },
                { label: t.server.version, value: product.version },
                { label: t.server.vendor, value: product.vendor },
                {
                  label: t.server.builtOn,
                  value: <Text fromServer>{product.built_on}</Text>,
                },
                { label: t.server.source, value: product.source },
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
                { label: t.server.started, value: <Moment at={node.started_at} /> },
              ]}
            />
          )}
        </DataView>
      </Section>
    </>
  );
}
