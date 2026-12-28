import { defaultOf, keyedOf, type Known, nameOf, type Setting, type Whole } from "./settings";
import { type Block, isBlock, join, same, type Value } from "./tree";

/**
 * What a change does that can shut somebody out, or can go wrong for the whole server. It is known by the kinds of the
 * settings and by what the server warns of, and never by their names.
 */
export type Danger = { path: string } & (
  | { risk: "gone"; name: string }
  | { risk: "yourself"; name: string }
  /** What tells something from the rest is another: the certificate of a client. */
  | { risk: "off" | "address" | "file" | "another" }
  | { risk: "warning"; setting: Setting }
);

/** `client` is that of whoever is signed in. */
export function dangersOf(
  settings: readonly Setting[],
  before: Block,
  after: Block,
  client: string,
): Danger[] {
  const wholes: [Whole, Whole] = [
    { settings, tree: before },
    { settings, tree: after },
  ];

  function ofBlock(inside: readonly Setting[], old: Block, now: Block, at: string): Danger[] {
    return inside.flatMap((described): Danger[] => {
      // Those of a case that no longer holds too.
      const keyed = new Map(wholes.flatMap((whole) => [...keyedOf([described], whole, at)]));
      const changed = [...keyed].filter(([key]) => !same(old[key], now[key]));
      if (described.kind === "one_of" && changed.some(([key]) => old[key] !== undefined))
        return [{ risk: "another", path: at }];
      return changed.flatMap(([key, setting]) =>
        ofSetting(setting, old[key], now[key], join(at, key)),
      );
    });
  }

  function ofSetting(
    setting: Known,
    old: Value | undefined,
    now: Value | undefined,
    path: string,
  ): Danger[] {
    const warned: Danger[] =
      setting.warning === undefined || now === undefined || same(now, defaultOf(setting))
        ? []
        : [{ risk: "warning", path, setting }];
    if (setting.kind === "address" || setting.kind === "file")
      return old === undefined ? warned : [{ risk: setting.kind, path }, ...warned];
    if (setting.kind === "block") {
      if (now === undefined && setting.turns_on) return [{ risk: "off", path }];
      const inside = ofBlock(
        setting.settings,
        isBlock(old) ? old : {},
        isBlock(now) ? now : {},
        path,
      );
      return [...warned, ...inside];
    }
    if (setting.kind === "list" && setting.items.kind === "block")
      return [...warned, ...ofBlocks(setting, setting.items.settings, old, now, path)];
    return warned;
  }

  function ofBlocks(
    list: Known,
    inside: readonly Setting[],
    old: Value | undefined,
    now: Value | undefined,
    path: string,
  ): Danger[] {
    const olds = Array.isArray(old) ? old : [];
    const nows = Array.isArray(now) ? now : [];
    /** By its name if it has one. If not, one that changed is one that is gone and another that came. */
    const sameOne = (one: Value | undefined, other: Value | undefined) => {
      const name = nameOf(list, one);
      return name === undefined ? same(one, other) : name === nameOf(list, other);
    };
    const gone = olds
      .map((block, at) => ({ block, at }))
      .filter(({ block }) => !nows.some((it) => sameOne(block, it)))
      .map(({ block, at }) => {
        const name = nameOf(list, block);
        const own = name === client ? "yourself" : "gone";
        return { risk: own, path: `${path}[${at}]`, name: name ?? "" } as const;
      });
    const stay = nows.flatMap((block, at): Danger[] => {
      const before = olds.find((it) => sameOne(block, it));
      if (same(before, block)) return [];
      const place = `${path}[${at}]`;
      const name = nameOf(list, block);
      const dangers = ofBlock(
        inside,
        isBlock(before) ? before : {},
        isBlock(block) ? block : {},
        place,
      );
      return before !== undefined && name === client
        ? [{ risk: "yourself", path: place, name }, ...dangers]
        : dangers;
    });
    return [...gone, ...stay];
  }

  return ofBlock(settings, before, after, "");
}
