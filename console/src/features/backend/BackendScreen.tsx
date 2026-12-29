import { type Schemas, usePlugin, useServer } from "#api";
import { useFormats } from "#i18n";
import {
  Alert,
  Code,
  DataView,
  Disclosure,
  KeyValueList,
  Link,
  PageHeader,
  RefreshButton,
  Section,
  Stack,
  Split,
  StatList,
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
          <Stack gap="vast">
            <Health plugin={it} />
            <Split aside={<WhatItIs plugin={it} />}>
              <Calls calls={it.calls} />
              <Capabilities capabilities={it.capabilities} />
            </Split>
          </Stack>
        )}
      </DataView>
      {/* While it comes, and if it does not, the profiles say it: it is the same answer. */}
      {server.data !== undefined && <InKmip kmip={server.data.kmip} />}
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

/** What it can be asked for in KMIP, whoever asks. */
function InKmip({ kmip: { operations, object_types } }: Pick<Schemas["Server"], "kmip">) {
  const t = useTexts();
  const { number } = useFormats();
  return (
    <Section title={t.kmip.title} description={t.kmip.description}>
      <Stack gap="medium">
        <KeyValueList
          items={[
            { label: t.kmip.objects, value: object_types.join(", ") },
            { label: t.kmip.operations, value: number(operations.length) },
          ]}
        />
        <Disclosure title={t.kmip.each}>
          <Table
            caption={t.kmip.each}
            captionHidden
            columns={[
              {
                key: "name",
                label: t.kmip.operation,
                cell: ({ name }) => <Code>{name}</Code>,
              },
              {
                key: "versions",
                label: t.kmip.versions,
                cell: ({ versions }) => versions.join(", "),
              },
            ]}
            rows={operations}
            rowKey={({ name }) => name}
          />
        </Disclosure>
      </Stack>
    </Section>
  );
}

const tones = { ok: "success", settling: "info", degraded: "warning", down: "danger" } as const;

/** Whether the backend works, what it means if it does not, and why it is so. */
function Health({ plugin: { name, version, backend } }: { plugin: Plugin }) {
  const t = useTexts();
  const { state, why } = backend;
  return (
    <Alert
      lead
      tone={tones[state]}
      title={t.health[state]}
      actions={state === "settling" && <Link to="/journal">{t.journal}</Link>}
    >
      <Stack gap="tiny">
        {(state === "down" || state === "settling") && <Text>{t.means[state]}</Text>}
        {why !== null && <Text fromServer>{why}</Text>}
        <Text>{t.through(name, version)}</Text>
      </Stack>
    </Alert>
  );
}

function WhatItIs({ plugin }: { plugin: Plugin }) {
  const t = useTexts();
  const { name, vendor, version, contract, process } = plugin;
  return (
    <Section title={t.plugin.title}>
      <KeyValueList
        aside
        items={[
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
          {
            label: t.calls.running,
            value: number(running),
            hint: t.calls.atOnce(at_once),
            lead: true,
          },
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
