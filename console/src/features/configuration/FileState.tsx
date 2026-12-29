import type { Schemas } from "#api";
import type { ConsolePath } from "#lib/path";
import {
  Alert,
  Code,
  Identifier,
  Inline,
  Moment,
  Prose,
  Stack,
  StatusBadge,
  Table,
  Text,
} from "#ui";

import { useSay } from "./around";
import { everySetting, type Setting } from "./settings";
import { SettingName } from "./SettingName";
import { useTexts } from "./texts";
import { type Value, valueAt } from "./tree";

export interface FileStateProps {
  configuration: Schemas["Configuration"];
  settings: readonly Setting[];
  addressOf: (path: string) => ConsolePath;
}

/**
 * What there is to know of the file before looking at what it says. What leads is where the server does not run with it: that
 * it was refused, that nobody has read it, what of it waits. Which file it is goes after.
 */
export function FileState({ configuration, settings, addressOf }: FileStateProps) {
  const t = useTexts();
  const {
    file,
    read_at: readAt,
    changed_since: changedSince,
    not_read_again: refused,
    waits_for_a_restart: waits,
  } = configuration;
  return (
    <Stack gap="medium">
      {file === null && (
        <Alert tone="info" title={t.file.lab.title}>
          <Text>{t.file.lab.does}</Text>
        </Alert>
      )}
      {refused !== null && (
        <Alert tone="danger" title={t.file.refused.title}>
          {refused.path !== null && <Code>{refused.path}</Code>}
          <Text fromServer>{refused.why}</Text>
          <Text>{changedSince ? t.file.refused.another : t.file.refused.still}</Text>
        </Alert>
      )}
      {refused === null && changedSince && (
        <Alert tone="warning" title={t.file.changed.title}>
          <Prose>{t.file.changed.does}</Prose>
        </Alert>
      )}
      {waits.length > 0 && (
        <Waiting
          waits={waits}
          configuration={configuration}
          settings={settings}
          addressOf={addressOf}
        />
      )}
      <Inline gap="large">
        {file !== null && refused === null && !changedSince && waits.length === 0 && (
          <StatusBadge tone="success" label={t.file.same} />
        )}
        {file !== null && <Identifier>{file}</Identifier>}
        <Inline gap="tiny">
          <Text size="small" muted inline>
            {t.file.readAt}
          </Text>
          <Moment at={readAt} />
        </Inline>
      </Inline>
    </Stack>
  );
}

function Waiting({
  waits,
  configuration,
  settings,
  addressOf,
}: FileStateProps & {
  waits: Schemas["Configuration"]["waits_for_a_restart"];
}) {
  const t = useTexts();
  const say = useSay();
  const settingOf = (path: string) => everySetting(settings).find((it) => it.path === path);
  const said = (path: string, value: Value | undefined) => {
    const setting = settingOf(path);
    if (setting !== undefined) return say.value(setting, value);
    return value === undefined ? t.values.unwritten : t.values.written;
  };
  return (
    <>
      <Alert tone="info" title={t.file.waits.title(waits.length)}>
        <Text>{t.file.waits.does}</Text>
      </Alert>
      <Table
        caption={t.file.waits.caption}
        captionHidden
        columns={[
          {
            key: "setting",
            label: t.file.waits.setting,
            cell: ({ path }) => <SettingName setting={settingOf(path)} path={path} />,
          },
          {
            key: "now",
            label: t.file.waits.now,
            cell: ({ path }) => said(path, valueAt(configuration.configuration, path)),
          },
          {
            key: "file",
            label: t.file.waits.file,
            cell: ({ path, value }) => said(path, value as Value | undefined),
          },
        ]}
        rows={waits}
        rowKey={({ path }) => path}
        rowTo={({ path }) => addressOf(path)}
      />
    </>
  );
}
