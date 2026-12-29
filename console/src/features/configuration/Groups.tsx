import type { ReactNode } from "react";

import type { Schemas } from "#api";
import { type Pane, Panes, Section } from "#ui";

import { useAround, useSay } from "./around";
import { cut } from "./Finder";
import { type Change, defaultOf, setHere, type Setting, settledOf } from "./settings";
import { SettingField, StrayValue } from "./SettingField";
import { SettingShown } from "./SettingShown";
import { useTexts } from "./texts";
import { type Block, isIn } from "./tree";

export interface GroupsProps {
  /** The one that the address says. */
  chosen: string | undefined;
  /** What the file says otherwise and waits for a restart. */
  waits: Schemas["Configuration"]["waits_for_a_restart"];
  /** What was changed here. */
  changes?: readonly Change[];
  onChange: (tree: Block) => void;
  /** One was chosen, by its path. */
  onChoose: (path: string) => void;
  /** What looks in all of them, and what it found, which takes their place. */
  finder: ReactNode;
  found: ReactNode;
}

/**
 * The groups of the file, which are the settings at its top, in the order of the description: their list, and the one that
 * is chosen. What was seen of the others stays drawn, because a change is of the whole file and what is half written in one
 * part must not be lost when another is looked at.
 */
export function Groups({
  chosen,
  waits,
  changes = [],
  onChange,
  onChoose,
  finder,
  found,
}: GroupsProps) {
  const t = useTexts();
  const say = useSay();
  const { whole, editable } = useAround();
  const { settings, tree } = whole;

  /** What the list says of a group: what was changed of it here, what waits, and what is not as it comes. */
  function marksOf(described: Setting): string[] {
    const setting = settledOf(described, whole, "");
    const at = setting.key ?? "";
    const value = tree[at];
    const changed = changes.filter(({ path }) => isIn(path, at)).length;
    const waiting = waits.filter(({ path }) => isIn(path, at)).length;
    const set = setHere(whole, [setting]).length;
    // One that is a single setting has its value in the list: there is nothing else to go in for.
    const isAlone = !["block", "list", "one_of"].includes(setting.kind);
    return [
      ...(isAlone ? [cut(say.value(setting, value ?? defaultOf(setting)))] : []),
      ...(changed === 0 ? [] : [t.marks.changed(changed)]),
      ...(waiting === 0 ? [] : [t.marks.waits(waiting)]),
      ...(Array.isArray(value) ? [t.marks.has(value.length)] : set === 0 ? [] : [t.marks.set(set)]),
      ...(setting.kind === "block" && setting.turns_on && value === undefined ? [t.off] : []),
    ];
  }

  const groups = settings.map((setting): Pane => {
    const path = setting.key ?? "";
    const { name, rest } = say.words(setting);
    const group = {
      setting,
      from: "",
      value: tree[path],
      onChange: (value: Block[string]) => {
        onChange({ ...tree, [path]: value });
      },
    };
    return {
      value: path,
      label: name,
      note: path,
      marks: marksOf(setting),
      path,
      content: (
        <Section title={name} description={rest}>
          {editable ? <SettingField {...group} placed /> : <SettingShown {...group} placed />}
        </Section>
      ),
    };
  });
  const strays = Object.entries(tree).flatMap(([key, value]): Pane[] =>
    value === undefined || settings.some((it) => it.key === key)
      ? []
      : [
          {
            value: key,
            label: key,
            path: key,
            content: (
              <Section title={key}>
                <StrayValue value={value} why={t.stray} />
              </Section>
            ),
          },
        ],
  );
  const panes = [...groups, ...strays];
  return (
    <Panes
      label={t.groups}
      panes={panes}
      value={found === undefined ? (chosen ?? panes[0]?.value) : undefined}
      onChange={onChoose}
      above={finder}
      instead={found}
    />
  );
}
