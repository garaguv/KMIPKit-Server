import type { Schemas } from "#api";
import { useFormats } from "#i18n";
import type { ConsolePath } from "#lib/path";
import { Code, Link, Section, Stack, StatusBadge, Table, Text } from "#ui";

import { useTexts } from "./texts";

type Service = Schemas["Infrastructure"]["services"][number];

const tones = { active: "success", off: "neutral", failing: "danger" } as const;

/** Where in the configuration each is turned on, or where it is said. */
const settings: Record<Service["name"], ConsolePath> = {
  kmip: "/configuration?setting=listen.address",
  https: "/configuration?setting=listen.https",
  console: "/configuration?setting=console.address",
  metrics: "/configuration?setting=metrics",
  status_socket: "/configuration?setting=status_socket",
  plugin: "/configuration?setting=plugin.name",
  postgresql: "/configuration?setting=catalogue.host",
};

/** All that listens and that the server uses, on and off: what is off says how it is turned on. */
export function Services({ services }: { services: readonly Service[] }) {
  const t = useTexts();
  const { number, list } = useFormats();
  const where = ({ name, state, address }: Service) => {
    if (address !== null) return <Code>{address}</Code>;
    if (state === "off") return <Link to={settings[name]}>{t.services.turnOn}</Link>;
    if (name === "plugin") return t.services.inside;
    return <Link to={settings[name]}>{t.services.inTheFile}</Link>;
  };
  return (
    <Section title={t.services.title}>
      <Table
        caption={t.services.caption}
        captionHidden
        columns={[
          {
            key: "name",
            label: t.services.service,
            cell: ({ name }) => (
              <Stack gap="none">
                <Text strong inline>
                  {t.services.names[name]}
                </Text>
                <Text size="small" muted inline>
                  {t.services.what[name]}
                </Text>
              </Stack>
            ),
          },
          {
            key: "state",
            label: t.services.state,
            cell: ({ state }) => (
              <StatusBadge tone={tones[state]} label={t.services.states[state]} />
            ),
          },
          { key: "address", label: t.services.address, cell: where },
          {
            key: "protocol",
            label: t.services.protocol,
            cell: ({ name, state, address, tls }) => {
              if (state === "off") return t.services.nothing;
              if (tls.length > 0) return t.services.tls(t.services.protocols[name], list(tls));
              if (name === "plugin")
                return address === null ? t.services.nothing : t.services.protocols.plugin;
              // It does not answer, and nobody knows how it would.
              if (state === "failing") return t.services.protocols[name];
              return t.services.plain(t.services.protocols[name]);
            },
          },
          {
            key: "connections",
            label: t.services.connections,
            align: "end",
            cell: ({ name, state, connections }) => {
              if (connections !== null)
                return t.machine.of(number(connections.open), number(connections.most));
              if (state === "active" && name === "https") return t.services.withKmip;
              return state === "off" ? t.services.nothing : t.services.notCounted;
            },
          },
        ]}
        rows={services}
        rowKey={({ name }) => name}
      />
    </Section>
  );
}
