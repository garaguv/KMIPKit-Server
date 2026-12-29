import { type Schemas, useServer } from "#api";
import { useNamed } from "#i18n";
import type { ConsolePath } from "#lib/path";
import { Code, DataView, KeyValueList, Link, Moment, Section, Stack, StatusBadge, Text } from "#ui";

import { useTexts } from "./texts";

type Status = Schemas["Status"];

/** Where one sees how each of what takes long goes. */
const screens: Record<Status["under_way"][number], ConsolePath> = {
  adoption: "/comparison?view=adoption",
  audit_verification: "/audit?view=chain",
  comparison: "/comparison",
};

/** How what the server leans on is, and what somebody asked for that goes on. */
export function StatusFacts({ status }: { status: Status }) {
  const t = useTexts();
  const named = useNamed();
  const { at, backend, comparison, under_way } = status;
  return (
    <Section title={t.now.title}>
      <KeyValueList
        aside
        items={[
          ...(under_way.length === 0
            ? []
            : [
                {
                  label: t.now.underWay,
                  value: (
                    <Stack gap="tiny">
                      {under_way.map((task) => (
                        <Link key={task} to={screens[task]}>
                          {named("task", task, task)}
                        </Link>
                      ))}
                    </Stack>
                  ),
                },
              ]),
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
        {({ product, node, addresses, kmip }) => (
          <KeyValueList
            aside
            items={[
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
