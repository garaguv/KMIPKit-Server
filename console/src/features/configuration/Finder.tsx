import { useState } from "react";
import { useLocation } from "react-router";

import type { ConsolePath } from "#lib/path";
import { Code, EmptyState, SearchInput, Stack, Table } from "#ui";

import { useAround, useSay } from "./around";
import { type Place, placesOf } from "./settings";
import { useTexts } from "./texts";

/** How many are shown: whoever looks for more writes another word. */
const most = 30;

/** Without its accents nor its capitals: `sesión` is found by "Sesion". */
const bare = (text: string) => text.normalize("NFD").replace(/\p{M}/gu, "").toLowerCase();

/** Finds a setting by its name, its place in the file or any word that is said of it, and goes to it. */
export function Finder({ addressOf }: { addressOf: (path: string) => ConsolePath }) {
  const t = useTexts();
  const say = useSay();
  const { whole } = useAround();
  const { key: visit } = useLocation();
  const [asked, setAsked] = useState({ text: "", visit });
  // Once it goes to one, there is nothing more to look for.
  const text = asked.visit === visit ? asked.text : "";
  const words = bare(text).split(/\s+/).filter(Boolean);

  function has({ setting, path, names }: Place) {
    const said = bare(
      [
        ...[path, setting.id, say.title(setting), say.summary(setting), ...names],
        ...[setting.title, setting.summary, setting.description, setting.warning],
        say.text(setting, "description")?.text,
      ].join(" "),
    );
    return words.every((word) => said.includes(word));
  }

  const found = words.length === 0 ? [] : placesOf(whole).filter(has);
  const shown = found.slice(0, most);
  return (
    <Stack gap="medium">
      <SearchInput
        label={t.search.label}
        hint={t.search.hint}
        value={text}
        onChange={(next) => {
          setAsked({ text: next, visit });
        }}
      />
      {words.length > 0 && found.length === 0 && (
        <EmptyState title={t.search.none.title} description={t.search.none.description} />
      )}
      {shown.length > 0 && (
        <Table
          caption={t.search.caption(found.length, shown.length)}
          columns={[
            {
              key: "setting",
              label: t.search.setting,
              cell: ({ path }) => <Code>{path}</Code>,
            },
            { key: "what", label: t.search.what, cell: ({ setting }) => say.summary(setting) },
            {
              key: "of",
              label: t.search.of,
              hideNarrow: true,
              cell: ({ names }) => (names.length === 0 ? null : names.join(" / ")),
            },
          ]}
          rows={shown}
          rowKey={({ setting, path }) => `${setting.id} ${path}`}
          rowTo={({ path }) => addressOf(path)}
        />
      )}
    </Stack>
  );
}
