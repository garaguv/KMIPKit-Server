import type { ReactNode } from "react";

import { Code, Disclosure, Identifier, Inline, KeyValueList, Secret, Stack, Text } from "#ui";

import { useAround, useBlockName, useSay } from "./around";
import { About, Facts } from "./Facts";
import { defaultOf, type Known, keyedOf, type Setting, settledOf } from "./settings";
import { StrayValue } from "./SettingField";
import { useTexts } from "./texts";
import { type Block, isBlock, isSecret, join, type Value } from "./tree";

interface ShownProps {
  setting: Setting;
  /** The path of the block that it is in. */
  from: string;
  value: Value | undefined;
  /** The page that explains what it is inside of. */
  page?: string | undefined;
  /** What is around it has said what it is. */
  placed?: boolean;
}

/** A setting for who may only look: what it is worth, and the same that is known of it with a control. */
export function SettingShown({
  setting: described,
  from,
  value,
  page,
  placed = false,
}: ShownProps) {
  const say = useSay();
  const { whole } = useAround();
  const setting = settledOf(described, whole, from);
  const path = setting.key === null ? from : join(from, setting.key);
  const { rest } = say.words(setting);
  const worth = <Worth setting={setting} path={path} value={value} />;
  // What has others inside is long: what it is goes before.
  const isLong =
    setting.kind === "block" || (setting.kind === "list" && setting.items.kind === "block");
  return (
    <Stack gap="small">
      {!isLong && worth}
      {!placed && rest !== undefined && <Text muted={!isLong}>{rest}</Text>}
      <Facts setting={setting} path={path} value={value} page={page} />
      {isLong && worth}
    </Stack>
  );
}

/** The settings of a block, each with its name. */
export function BlockShown({
  settings,
  from,
  value,
  page,
}: {
  settings: readonly Setting[];
  from: string;
  value: Block;
  page: string;
}) {
  const t = useTexts();
  const say = useSay();
  const { whole } = useAround();
  const known = keyedOf(settings, whole, from);
  const items = settings.map((described) => {
    const setting = settledOf(described, whole, from);
    const label = say.words(setting).name;
    if (setting.kind !== "one_of")
      return {
        key: described.id,
        label,
        path: join(from, setting.key ?? ""),
        value: (
          <SettingShown
            setting={setting}
            from={from}
            value={value[setting.key ?? ""]}
            page={page}
          />
        ),
      };
    // The one that is written, and where: nothing else of it is.
    const chosen = setting.options.find(({ key }) => value[key ?? ""] !== undefined);
    return {
      key: described.id,
      label,
      path: chosen && join(from, chosen.key ?? ""),
      value: (
        <Stack gap="small">
          <Facts setting={setting} path={from} value={value} page={page} />
          {chosen === undefined && (
            <Inline>
              <Text inline muted>
                {t.values.unwritten}
              </Text>
              {setting.options.map(({ id, key }) => (
                <Code key={id} quiet>
                  {key ?? ""}
                </Code>
              ))}
            </Inline>
          )}
          {chosen !== undefined && (
            <>
              <Code>{chosen.key ?? ""}</Code>
              <SettingShown
                setting={chosen}
                from={from}
                value={value[chosen.key ?? ""]}
                page={page}
              />
            </>
          )}
        </Stack>
      ),
    };
  });
  const strays = Object.entries(value).flatMap(([key, it]) =>
    it === undefined || known.has(key)
      ? []
      : [
          {
            key,
            label: key,
            path: join(from, key),
            value: <StrayValue value={it} why={t.stray} />,
          },
        ],
  );
  return <KeyValueList items={[...items, ...strays]} />;
}

/** A block that is not in the file: that it is not, and what each of its settings would be worth. */
export function Unwritten({
  setting,
  path,
}: {
  setting: Extract<Known, { kind: "block" }>;
  path: string;
}) {
  const t = useTexts();
  return (
    <Stack gap="small">
      <Text muted>{setting.turns_on ? t.unwritten.off : t.unwritten.defaults}</Text>
      <BlockShown settings={setting.settings} from={path} value={{}} page={setting.page} />
    </Stack>
  );
}

/** What a setting is worth: what is written or, if nothing is, what holds. */
function Worth({
  setting,
  path,
  value,
}: {
  setting: Known;
  path: string;
  value: Value | undefined;
}) {
  const say = useSay();
  const blockName = useBlockName();
  const worth = value ?? defaultOf(setting);
  const text = (it: Value | undefined, of: Setting = setting): ReactNode => {
    if (typeof it !== "string") return <Text inline>{say.value(of, it)}</Text>;
    return of.kind === "fingerprint" ? <Identifier>{it}</Identifier> : <Code>{it}</Code>;
  };

  if (isSecret(worth)) return <Secret set from={worth.from} />;
  if (setting.kind === "secret" || setting.kind === "free")
    return <Secret set={worth !== undefined} />;
  if (setting.kind === "block")
    return isBlock(worth) ? (
      <BlockShown settings={setting.settings} from={path} value={worth} page={setting.page} />
    ) : (
      <Unwritten setting={setting} path={path} />
    );
  if (!Array.isArray(worth) || worth.length === 0) {
    if (worth === undefined || Array.isArray(worth))
      return <Text muted>{say.value(setting, worth)}</Text>;
    const known = setting.kind === "choice" ? setting.choices : [];
    const found = known.find((it) => it.value === worth);
    const meaning = found && say.meaning(setting, found);
    return (
      <Inline>
        {text(worth)}
        {meaning !== undefined && <Text inline>{meaning}</Text>}
      </Inline>
    );
  }
  if (setting.kind !== "list") return <Text>{say.value(setting, worth)}</Text>;
  const { items } = setting;
  if (items.kind !== "block")
    return (
      <Inline>
        {worth.map((it, at) => {
          const own = `${path}[${at}]`;
          return (
            <Text key={own} inline>
              {text(it, items)}
            </Text>
          );
        })}
      </Inline>
    );
  return (
    <Stack gap="small">
      {worth.map((it, at) => {
        const own = `${path}[${at}]`;
        return (
          <Disclosure key={own} title={blockName(setting, it) || own} path={own}>
            <About setting={items} />
            <BlockShown
              settings={items.settings}
              from={own}
              value={isBlock(it) ? it : {}}
              page={setting.page}
            />
          </Disclosure>
        );
      })}
    </Stack>
  );
}
