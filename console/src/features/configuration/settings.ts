import type { Schemas } from "#api";

import { type Block, isBlock, join, type Value, valueAt } from "./tree";

/** What the server says of a setting. Nothing here knows any of them: only the kinds that there are. */
export type Setting = Schemas["Setting"];
/** One whose case is known. */
export type Known = Exclude<Setting, { kind: "cases" }>;

/** The settings that one has inside, of whatever case. */
function inside(setting: Setting): Setting[] {
  switch (setting.kind) {
    case "block":
      return setting.settings;
    case "one_of":
      return setting.options;
    case "list":
      return [setting.items];
    case "cases":
      return setting.cases.map((it) => it.setting);
    default:
      return [];
  }
}

/** Every setting that is described, those of the cases that do not hold too. */
export const everySetting = (settings: readonly Setting[]): Setting[] =>
  settings.flatMap((it) => [it, ...everySetting(inside(it))]);

/** What holds when nobody wrote it. A list that says nothing is empty. */
export function defaultOf(setting: Setting): Value | undefined {
  if (setting.kind === "list") return setting.default ?? [];
  return "default" in setting ? setting.default : undefined;
}

/** `clients[].users` as it is for `clients[1].name`: `clients[1].users`. */
export function beside(path: string, from: string): string {
  const numbers = from.match(/\[\d*\]/g) ?? [];
  return path.replaceAll("[]", () => numbers.shift() ?? "[]");
}

/** What there is around a setting: all that is described, and all that is written. */
export interface Whole {
  settings: readonly Setting[];
  tree: Block;
}

/** The setting itself or, if it depends on others, that of the first case that holds. `from` is the block it is in. */
export function settledOf(setting: Setting, whole: Whole, from: string): Known {
  if (setting.kind !== "cases") return setting;
  const holds = ({ path, written, is }: (typeof setting.cases)[number]["when"][number]) => {
    const value = valueAt(whole.tree, beside(path, from));
    if (written !== undefined && written !== (value !== undefined)) return false;
    if (is === undefined) return true;
    const described = everySetting(whole.settings).find((it) => it.path === path);
    const worth = value ?? (described && defaultOf(described));
    return typeof worth !== "object" && String(worth) === is;
  };
  const found = setting.cases.find(({ when }) => when.every(holds));
  // The contract has a last case that always holds.
  if (found === undefined) throw new Error(`No case of ${setting.id} holds.`);
  return settledOf(found.setting, whole, from);
}

/** The settings of a block that are written in it, by their key: those of a `one_of` are all there. */
export const keyedOf = (
  settings: readonly Setting[],
  whole: Whole,
  from: string,
): Map<string, Known> =>
  new Map(
    settings.flatMap((setting): [string, Known][] => {
      if (setting.kind === "one_of") return [...keyedOf(setting.options, whole, from)];
      return setting.key === null ? [] : [[setting.key, settledOf(setting, whole, from)]];
    }),
  );

/** What names a block of a list, or nothing if nothing does. */
export function nameOf(list: Setting, item: Value | undefined): string | undefined {
  if (list.kind !== "list" || list.named_by === undefined || !isBlock(item)) return undefined;
  const name = item[list.named_by];
  return typeof name === "string" || typeof name === "number" ? String(name) : undefined;
}

/** A setting in its place of this file. */
export interface Place {
  setting: Known;
  /** As the server writes it: `clients[1].name`. With `[]` if the list has nothing. That of a `one_of` is its block. */
  path: string;
  /** Those of the blocks it is inside of, from the outside. */
  names: string[];
}

/** Every place there is or could be, in the order of the description: a block of a list is one, and a text of a list is not. */
export function placesOf(
  whole: Whole,
  settings: readonly Setting[] = whole.settings,
  from = "",
  names: string[] = [],
): Place[] {
  return settings.flatMap((described) => {
    const setting = settledOf(described, whole, from);
    const path = setting.key === null ? from : join(from, setting.key);
    const here = { setting, path, names };
    if (setting.kind === "block") return [here, ...placesOf(whole, setting.settings, path, names)];
    if (setting.kind === "one_of") return [here, ...placesOf(whole, setting.options, path, names)];
    if (setting.kind !== "list" || setting.items.kind !== "block") return [here];
    const { items } = setting;
    const written = valueAt(whole.tree, path);
    if (!Array.isArray(written) || written.length === 0)
      return [here, ...placesOf(whole, [items], `${path}[]`, names)];
    return [
      here,
      ...written.flatMap((block, at) => {
        const name = nameOf(setting, block);
        const own = name === undefined ? names : [...names, name];
        return placesOf(whole, [items], `${path}[${at}]`, own);
      }),
    ];
  });
}

/**
 * The path of what an address asks for: a path as the server writes it, or the `id` of a setting with what names each
 * block it is inside of. `undefined` if there is no such place now: a client that was taken out, the settings of
 * another plugin.
 */
export function pathOf(whole: Whole, asked: string, names: readonly string[]): string | undefined {
  const places = placesOf(whole);
  const [found, another] = places.filter(
    (it) => it.setting.id === asked && JSON.stringify(it.names) === JSON.stringify(names),
  );
  // Of the blocks of a list, and of none in particular: the list.
  const list = asked.slice(0, asked.indexOf("["));
  if (another !== undefined) return list;
  if (found !== undefined) {
    const { setting, path } = found;
    if (setting.kind !== "one_of") return path;
    // What it has is at the one that is chosen.
    const block = valueAt(whole.tree, path);
    const chosen = setting.options.find(
      ({ key }) => isBlock(block) && block[key ?? ""] !== undefined,
    );
    return chosen === undefined ? path : join(path, chosen.key ?? "");
  }
  if (asked === "") return undefined;
  // What the server writes: a setting, one of the texts of a list, or something that is not described.
  if (places.some(({ path }) => path === asked) || valueAt(whole.tree, asked) !== undefined)
    return asked;
  return names.length === 0 && places.some(({ setting }) => setting.id === asked)
    ? list
    : undefined;
}

/**
 * What goes to the server: neither what has nothing written, nor a block that was left with nothing, unless that turns
 * something on. What is not described goes as it came.
 */
export function writtenOf(
  whole: Whole,
  settings: readonly Setting[] = whole.settings,
  block: Block = whole.tree,
  from = "",
): Block {
  const keyed = keyedOf(settings, whole, from);
  const clean = (setting: Known | undefined, value: Value, path: string): Value | undefined => {
    if (setting?.kind === "list" && setting.items.kind === "block" && Array.isArray(value)) {
      const { items } = setting;
      return value.map((it, at) =>
        isBlock(it) ? writtenOf(whole, items.settings, it, `${path}[${at}]`) : it,
      );
    }
    if (setting?.kind !== "block" || !isBlock(value)) return value;
    const left = writtenOf(whole, setting.settings, value, path);
    const emptied = Object.keys(left).length === 0 && Object.keys(value).length > 0;
    return emptied && !setting.turns_on ? undefined : left;
  };
  return Object.fromEntries(
    Object.entries(block).flatMap(([key, value]) => {
      if (value === undefined) return [];
      const left = clean(keyed.get(key), value, join(from, key));
      return left === undefined ? [] : [[key, left]];
    }),
  );
}
