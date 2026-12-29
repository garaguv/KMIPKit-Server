import { type ReactNode, useState } from "react";
import { useLocation } from "react-router";

import { hasWords } from "#lib/bare";
import type { ConsolePath } from "#lib/path";
import { EmptyState, SearchInput, Stack, Switch, Table, type TableColumn, Text } from "#ui";

import { useAround, useSay } from "./around";
import { defaultOf, type Place, placesOf, setHere } from "./settings";
import { SettingName } from "./SettingName";
import { useTexts } from "./texts";
import { isBlock, valueAt } from "./tree";

/** How many are shown: whoever looks for more writes another word. */
const most = 30;

/** What is looked for in all the settings. */
export interface Asked {
  text: string;
  /** Only what is not at its default. */
  onlySet: boolean;
}

/**
 * What is looked for, in one visit: once it goes to a setting there is nothing more to look for, and who comes back from
 * there finds it as it was.
 */
export function useAsked(): [Asked, (asked: Partial<Asked>) => void] {
  const { key: visit } = useLocation();
  const [kept, setKept] = useState({ text: "", onlySet: false, visit });
  const asked = kept.visit === visit ? kept : { text: "", onlySet: false };
  return [
    asked,
    (next) => {
      setKept({ ...asked, ...next, visit });
    },
  ];
}

/** Whether something is looked for. */
export const isAsked = ({ text, onlySet }: Asked) => onlySet || text.trim() !== "";

export interface FinderProps {
  asked: Asked;
  onAsk: (asked: Partial<Asked>) => void;
}

/** What looks in all the settings: by a name, a place in the file or any word, and what somebody set. */
export function Finder({ asked, onAsk }: FinderProps) {
  const t = useTexts();
  return (
    <Stack gap="medium">
      <SearchInput
        apart
        label={t.search.label}
        value={asked.text}
        onChange={(text) => {
          onAsk({ text });
        }}
      />
      <Switch
        label={t.search.onlySet}
        checked={asked.onlySet}
        onChange={(onlySet) => {
          onAsk({ onlySet });
        }}
      />
    </Stack>
  );
}

/** A long list is cut: it is whole where the row goes. */
export const cut = (text: string) => (text.length > 90 ? `${text.slice(0, 90)}…` : text);

/** The settings that have what is looked for, each with its value and the way to it. */
export function Found({
  asked,
  addressOf,
}: Pick<FinderProps, "asked"> & { addressOf: (path: string) => ConsolePath }) {
  const t = useTexts();
  const say = useSay();
  const { whole } = useAround();

  const has = ({ setting, path, names }: Place) =>
    hasWords(
      [
        ...[path, setting.id, say.words(setting).name, say.summary(setting), ...names],
        ...[setting.title, setting.summary, setting.description, setting.warning],
        say.text(setting, "description")?.text,
        say.text(setting, "warning")?.text,
      ].join(" "),
      asked.text,
    );
  const found = (asked.onlySet ? setHere(whole) : placesOf(whole)).filter(has);
  // What somebody set is not so much, and is looked at whole.
  const shown = asked.onlySet ? found : found.slice(0, most);
  if (found.length === 0)
    return <EmptyState title={t.search.none.title} description={t.search.none.description} />;

  function worth({ setting, path }: Place): ReactNode {
    const value = valueAt(whole.tree, path);
    if (setting.kind === "one_of") {
      const chosen = setting.options.find(
        ({ key }) => isBlock(value) && value[key ?? ""] !== undefined,
      );
      return chosen && say.words(chosen).name;
    }
    if (setting.kind === "block") return value === undefined ? t.off : t.on;
    return cut(say.value(setting, value ?? defaultOf(setting)));
  }
  // The last is of what is inside of a list, which counts as one for what somebody set.
  const columns: TableColumn<Place>[] = [
    { key: "setting", label: t.search.setting, cell: (it) => <SettingName {...it} /> },
    { key: "value", label: t.search.value, cell: worth },
    {
      key: "default",
      label: t.search.otherwise,
      hideNarrow: true,
      cell: ({ setting }) =>
        "default" in setting ? (
          <Text muted>{cut(say.value(setting, defaultOf(setting)))}</Text>
        ) : null,
    },
    {
      key: "of",
      label: t.search.of,
      hideNarrow: true,
      cell: ({ names }) => (names.length === 0 ? null : names.join(" / ")),
    },
  ];
  return (
    <Table
      caption={
        asked.onlySet
          ? t.search.captionSet(found.length)
          : t.search.caption(found.length, shown.length)
      }
      columns={asked.onlySet ? columns.slice(0, 3) : columns}
      rows={shown}
      rowKey={({ setting, path }) => `${setting.id} ${path}`}
      rowTo={({ path }) => addressOf(path)}
    />
  );
}
