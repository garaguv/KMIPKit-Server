import { useState } from "react";
import { useLocation } from "react-router";

import type { ConsolePath } from "#lib/path";
import { Button, Dialog, Table } from "#ui";

import { useSay } from "./around";
import type { Change } from "./settings";
import { SettingName } from "./SettingName";
import { useTexts } from "./texts";
import { isSecret, type Value } from "./tree";

export interface DifferenceProps {
  changes: readonly Change[];
  addressOf: (path: string) => ConsolePath;
}

/** What was changed here and is not in the file, one by one, and the way to each. The server is asked for nothing. */
export function Difference({ changes, addressOf }: DifferenceProps) {
  const t = useTexts();
  const say = useSay();
  // It closes when it takes to one of them.
  const { key: visit } = useLocation();
  const [opened, setOpened] = useState<string>();

  const said = ({ setting }: Change, value: Value | undefined) => {
    if (setting?.kind === "block") return value === undefined ? t.off : t.on;
    if (setting !== undefined) return say.value(setting, value);
    return value === undefined ? t.values.unwritten : t.values.written;
  };
  return (
    <>
      <Button
        label={t.difference.open}
        onPress={() => {
          setOpened(visit);
        }}
      />
      <Dialog
        open={opened === visit}
        onClose={() => {
          setOpened(undefined);
        }}
        title={t.difference.title}
      >
        <Table
          caption={t.difference.title}
          captionHidden
          columns={[
            {
              key: "setting",
              label: t.file.waits.setting,
              cell: ({ setting, path }) => <SettingName setting={setting} path={path} />,
            },
            {
              key: "file",
              label: t.file.waits.file,
              cell: (change) => said(change, change.before),
            },
            {
              key: "here",
              label: t.difference.here,
              // Neither of two secrets is shown, and they are not the same.
              cell: (change) =>
                isSecret(change.before) && change.after !== undefined
                  ? t.difference.newSecret
                  : said(change, change.after),
            },
          ]}
          rows={changes}
          rowKey={({ path }) => path}
          rowTo={({ path }) => addressOf(path)}
        />
      </Dialog>
    </>
  );
}
