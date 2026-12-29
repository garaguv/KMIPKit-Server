import type { Schemas } from "#api";
import { useFormats, useNamed } from "#i18n";
import {
  Badge,
  Code,
  Grid,
  Identifier,
  Inline,
  type KeyValue,
  KeyValueList,
  Section,
  Stack,
  Table,
  Text,
} from "#ui";

import { byCall, type Support } from "./supports";
import { useTexts } from "./texts";

type Of = Schemas["Plugin"]["capabilities"];

/** What the plugin says it can do, by what it is about, and then its calls and the libraries it loaded. */
export function Capabilities({ capabilities }: { capabilities: Of }) {
  const t = useTexts();
  const named = useNamed();
  const { exact } = useFormats();
  const { storage, protection, labels, listing, keeps, destroy, understands } = capabilities;
  const means = (field: string, value: string) => named("capability", `${field}.${value}`, value);
  const names = (label: string, meaning: string, values: string[]): KeyValue => ({
    label,
    value: (
      <Stack gap="tiny">
        {values.length === 0 ? (
          <Text>{t.can.none}</Text>
        ) : (
          <Inline>
            {values.map((it) => (
              <Badge key={it} label={it} />
            ))}
          </Inline>
        )}
        <Text size="small" muted>
          {meaning}
        </Text>
      </Stack>
    ),
  });
  return (
    <>
      <Section title={t.can.title} description={t.can.description}>
        <Grid gap="vast">
          <Section title={t.can.keys} level={3}>
            <KeyValueList
              aside
              items={[
                { label: t.can.storage, value: means("storage", storage) },
                names(t.can.protection, t.can.protectionMeans, protection),
                { label: t.can.destroy, value: means("destroy", destroy) },
              ]}
            />
          </Section>
          <Section title={t.can.finding} level={3}>
            <KeyValueList
              aside
              items={[
                { label: t.can.listing, value: means("listing", listing) },
                { label: t.can.labels, value: means("labels", String(labels)) },
                names(t.can.keeps, t.can.keepsMeans, keeps),
              ]}
            />
          </Section>
          <Section title={t.can.talking} level={3}>
            <KeyValueList
              aside
              items={[
                { label: t.can.largest, value: exact(capabilities.max_message_bytes, "size") },
                names(t.can.understands, t.can.understandsMeans, understands),
              ]}
            />
          </Section>
        </Grid>
      </Section>
      <Section title={t.supports.title} description={t.supports.description}>
        {capabilities.supports.length === 0 ? (
          <Text>{t.supports.none}</Text>
        ) : (
          <Table
            caption={t.supports.caption}
            captionHidden
            columns={[
              {
                key: "call",
                label: t.supports.call,
                cell: ({ call }) => (
                  <Stack gap="none">
                    <Text>{means("call", call)}</Text>
                    <Code>{call}</Code>
                  </Stack>
                ),
              },
              { key: "keys", label: t.supports.keys, cell: ({ keys }) => <Keys of={keys} /> },
            ]}
            rows={byCall(capabilities.supports)}
            rowKey={({ call }) => call}
          />
        )}
      </Section>
      {capabilities.loaded.length > 0 && (
        <Section title={t.loaded.title} description={t.loaded.description}>
          <Table
            caption={t.loaded.caption}
            captionHidden
            columns={[
              { key: "path", label: t.loaded.path, cell: ({ path }) => <Code>{path}</Code> },
              {
                key: "sha256",
                label: t.loaded.sha256,
                cell: ({ sha256 }) => <Identifier>{sha256}</Identifier>,
              },
            ]}
            rows={capabilities.loaded}
            rowKey={({ path, sha256 }) => `${path} ${sha256}`}
          />
        </Section>
      )}
    </>
  );
}

/** With which keys: a line for each class, and in it each algorithm with its sizes. */
function Keys({ of }: { of: { class: Support["class"]; kinds: string[] }[] }) {
  const t = useTexts();
  const named = useNamed();
  return (
    <Stack gap="tiny">
      {of.map(({ class: name, kinds }) => (
        <Inline key={name ?? ""} gap="tiny">
          <Text inline muted>
            {name === null ? t.supports.any : named("capability", `class.${name}`, name)}
          </Text>
          {kinds.map((kind) => (
            <Badge key={kind} label={kind} />
          ))}
        </Inline>
      ))}
    </Stack>
  );
}
