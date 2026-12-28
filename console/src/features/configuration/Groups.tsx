import type { Schemas } from "#api";
import { Disclosure, Stack } from "#ui";

import { useAround, useSay } from "./around";
import { defaultOf, placesOf, type Setting, settledOf } from "./settings";
import { SettingField, StrayValue } from "./SettingField";
import { SettingShown } from "./SettingShown";
import { useTexts } from "./texts";
import { type Block, isBlock, isIn, same, valueAt } from "./tree";

export interface GroupsProps {
  /** What the file says otherwise and waits for a restart. */
  waits: Schemas["Configuration"]["waits_for_a_restart"];
  onChange: (tree: Block) => void;
  /** One was opened, by its path. */
  onOpen: (path: string) => void;
}

/**
 * The groups of the file, which are the settings at its top, in the order of the description. They are the navigation of
 * the screen too: each opens in its place, and what was opened stays drawn, because a change is of the whole file and
 * what is half written in one part must not be lost when another is looked at.
 */
export function Groups({ waits, onChange, onOpen }: GroupsProps) {
  const say = useSay();
  const { whole, editable } = useAround();
  const { settings, tree } = whole;
  const headOf = useHead(waits);
  const strays = Object.entries(tree).filter(
    ([key, value]) => value !== undefined && !settings.some((it) => it.key === key),
  );
  return (
    <Stack gap="small">
      {settings.map((setting) => {
        const path = setting.key ?? "";
        const group = {
          setting,
          from: "",
          value: tree[path],
          onChange: (value: Block[string]) => {
            onChange({ ...tree, [path]: value });
          },
        };
        const name = say.name(setting);
        return (
          <Disclosure
            key={setting.id}
            title={name === path ? path : `${path} · ${name}`}
            description={headOf(setting)}
            path={path}
            onOpen={() => {
              onOpen(path);
            }}
          >
            {editable ? <SettingField {...group} placed /> : <SettingShown {...group} />}
          </Disclosure>
        );
      })}
      {strays.map(([key, value]) => (
        <Disclosure key={key} title={key} path={key}>
          {value !== undefined && <StrayValue value={value} />}
        </Disclosure>
      ))}
    </Stack>
  );
}

/** Gives what the head of a closed group says: what it is, and what of it is not as it comes, waits or was changed here. */
function useHead(waits: GroupsProps["waits"]) {
  const t = useTexts();
  const say = useSay();
  const { whole, file, editable } = useAround();
  return (described: Setting): string => {
    const setting = settledOf(described, whole, "");
    const at = setting.key ?? "";
    const value = whole.tree[at];
    const leaves = placesOf(whole, [setting])
      // A list of blocks counts as one: what is in each is of each.
      .filter((it) => !it.path.includes("[") && it.setting.kind !== "block")
      .map((it) => ({ ...it, value: valueAt(whole.tree, it.path) }));
    const differs = leaves.filter(
      (it) =>
        it.value !== undefined &&
        !(it.setting.kind === "list" && it.setting.items.kind === "block") &&
        ("default" in it.setting || it.setting.kind === "list") &&
        !same(it.value, defaultOf(it.setting)),
    ).length;
    const waiting = waits.filter(({ path }) => isIn(path, at)).length;
    const changed = editable
      ? leaves.filter((it) => !same(it.value, valueAt(file, it.path))).length +
        // What was turned on or off with nothing else in it.
        (isBlock(value) === isBlock(file[at]) ? 0 : 1)
      : 0;
    const summary = say.summary(setting);
    return [
      ...(summary === `${say.name(setting)}.` ? [] : [summary]),
      ...(Array.isArray(value) ? [t.head.has(value.length)] : []),
      ...(setting.kind === "block" && setting.turns_on && value === undefined ? [t.head.off] : []),
      ...(setting.kind === "block" || setting.kind === "list"
        ? []
        : [t.head.is(say.value(setting, value ?? defaultOf(setting)))]),
      ...(differs === 0 ? [] : [t.head.differs(differs)]),
      ...(waiting === 0 ? [] : [t.head.waits(waiting)]),
      ...(changed === 0 ? [] : [t.head.changed(changed)]),
    ].join(" ");
  };
}
