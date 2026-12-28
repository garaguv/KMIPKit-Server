import { type Schemas, usePlugin, useServer } from "#api";
import { useFormats } from "#i18n";
import {
  Alert,
  Code,
  DataView,
  KeyValueList,
  Link,
  PageHeader,
  RefreshButton,
  Section,
  Stack,
  StatList,
  StatusBadge,
  Table,
  Text,
} from "#ui";

import { Capabilities } from "./Capabilities";
import { useTexts } from "./texts";

type Plugin = Schemas["Plugin"];

export function BackendScreen() {
  const t = useTexts();
  const plugin = usePlugin();
  const server = useServer();
  return (
    <>
      <PageHeader
        title={t.title}
        description={t.description}
        actions={<RefreshButton answer={plugin} />}
      />
      <DataView answer={plugin} what={t.plugin.what} empty="never">
        {(it) => (
          <Stack>
            <Health backend={it.backend} />
            <WhatItIs plugin={it} />
            <Calls calls={it.calls} />
            <Capabilities capabilities={it.capabilities} />
          </Stack>
        )}
      </DataView>
      <Section title={t.profiles.title} description={t.profiles.description}>
        <DataView
          answer={server}
          what={t.profiles.what}
          skeleton="table"
          empty={{
            when: ({ kmip }) => kmip.profiles.length === 0,
            title: t.profiles.none.title,
            description: t.profiles.none.description,
            actions: (
              <Link to="/configuration?setting=listen.minimum_tls_version">
                {t.profiles.none.setting}
              </Link>
            ),
          }}
        >
          {({ kmip }) => (
            <Table
              caption={t.profiles.caption}
              captionHidden
              columns={[
                { key: "name", label: t.profiles.name, cell: ({ name }) => name },
                { key: "version", label: t.profiles.version, cell: ({ version }) => version },
              ]}
              rows={kmip.profiles}
              rowKey={({ name, version }) => `${name} ${version}`}
            />
          )}
        </DataView>
      </Section>
    </>
  );
}

const tones = { settling: "info", degraded: "warning", down: "danger" } as const;

/** What it means that the backend is not well, and why it is so. When it is well there is nothing to say. */
function Health({ backend: { state, why } }: { backend: Plugin["backend"] }) {
  const t = useTexts();
  if (state === "ok") return null;
  return (
    <Alert
      tone={tones[state]}
      title={t.health[state]}
      actions={state === "settling" && <Link to="/journal">{t.health.journal}</Link>}
    >
      {why !== null && <Text fromServer>{why}</Text>}
    </Alert>
  );
}

function WhatItIs({ plugin }: { plugin: Plugin }) {
  const t = useTexts();
  const { name, vendor, version, contract, process, backend } = plugin;
  return (
    <Section title={t.plugin.title}>
      <KeyValueList
        items={[
          {
            label: t.plugin.backend,
            value: <StatusBadge kind="backend" name={backend.state} />,
          },
          { label: t.plugin.name, value: name },
          { label: t.plugin.vendor, value: vendor },
          { label: t.plugin.version, value: version },
          { label: t.plugin.contract, value: contract.join(", ") },
          {
            label: t.plugin.where,
            value:
              process === null ? (
                t.plugin.inside
              ) : (
                <Stack gap="tiny">
                  <Text>{t.plugin.apart(process.user_id)}</Text>
                  <Code>{process.socket}</Code>
                </Stack>
              ),
          },
        ]}
      />
    </Section>
  );
}

function Calls({ calls }: { calls: Plugin["calls"] }) {
  const t = useTexts();
  const { number, exact } = useFormats();
  const { running, waiting, at_once, timeout_seconds } = calls;
  return (
    <Section
      title={t.calls.title}
      description={t.calls.description}
      actions={<Link to="/metrics">{t.calls.metrics}</Link>}
    >
      <StatList
        items={[
          { label: t.calls.running, value: number(running), hint: t.calls.atOnce(at_once) },
          { label: t.calls.waiting, value: number(waiting), hint: t.calls.turn },
          {
            label: t.calls.timeout,
            value: exact(timeout_seconds, "duration"),
            hint: t.calls.timeoutHint,
          },
        ]}
      />
    </Section>
  );
}
