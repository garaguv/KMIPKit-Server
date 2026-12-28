import { nameOf, type Setting, settledOf, type Whole } from "./settings";
import { type Block, isBlock, isSecret, join, same, type Value } from "./tree";

export interface Rebased {
  tree: Block;
  /** The places where the file changed too, and what was written here is not kept. */
  lost: string[];
}

/**
 * The same without its secrets. Each is by its place in one reading of the file, and in another that place may be of
 * somebody else: one that cannot be told to be the same is asked for again, and never sent.
 */
function withoutSecrets(value: Value | undefined): Value | undefined {
  if (isSecret(value)) return undefined;
  if (Array.isArray(value)) return value.map(withoutSecrets);
  if (!isBlock(value)) return value;
  return Object.fromEntries(Object.entries(value).map(([key, it]) => [key, withoutSecrets(it)]));
}

/**
 * Puts what somebody changed here on what the file is now. `was` is what the file was when they began, and `now` has
 * the secrets of the new reading. What only one side changed is kept; of what both did, it is that of the file, and
 * `lost` says where. The blocks of a list that have names are told apart by them.
 */
export function rebase(settings: readonly Setting[], was: Block, mine: Block, now: Block): Rebased {
  const lost: string[] = [];
  const whole: Whole = { settings, tree: now };

  function blocks(inside: readonly Setting[], at: string, [before, own, other]: Block[]): Block {
    const byKey = new Map(
      inside.flatMap((it) => (it.kind === "one_of" ? it.options : [it])).map((it) => [it.key, it]),
    );
    return Object.fromEntries(
      Object.keys({ ...other, ...own }).map((key) => [
        key,
        merge(byKey.get(key), at, join(at, key), [before?.[key], own?.[key], other?.[key]]),
      ]),
    );
  }

  function merge(
    described: Setting | undefined,
    from: string,
    at: string,
    [before, own, other]: (Value | undefined)[],
  ): Value | undefined {
    if (same(own, before)) return other;
    if (same(other, before) || same(other, own)) return own;
    // Whether a secret is another nobody says. A new one that was given here stays, and one that was there is the new one.
    if (isSecret(before) && isSecret(other)) return isSecret(own) ? other : own;
    const setting = described && settledOf(described, whole, from);
    if (isBlock(own) && isBlock(other)) {
      const inside = setting?.kind === "block" ? setting.settings : [];
      return blocks(inside, at, [isBlock(before) ? before : {}, own, other]);
    }
    if (
      setting?.kind === "list" &&
      setting.named_by !== undefined &&
      setting.items.kind === "block"
    ) {
      const { settings: inside } = setting.items;
      const listOf = (list: Value | undefined) => (Array.isArray(list) ? list : []);
      const find = (list: Value | undefined, name: string | undefined) =>
        name === undefined ? undefined : listOf(list).find((it) => nameOf(setting, it) === name);
      const result: (Value | undefined)[] = [];
      for (const their of listOf(other)) {
        const name = nameOf(setting, their);
        const old = find(before, name);
        const my = find(own, name);
        const path = `${at}[${result.length}]`;
        if (isBlock(my) && isBlock(their))
          result.push(blocks(inside, path, [isBlock(old) ? old : {}, my, their]));
        // If it was taken out here, and there it is as it was, it goes.
        else if (old === undefined || !same(withoutSecrets(old), withoutSecrets(their))) {
          if (old !== undefined) lost.push(path);
          result.push(their);
        }
      }
      for (const my of listOf(own)) {
        const name = nameOf(setting, my);
        if (find(other, name) !== undefined) continue;
        const old = find(before, name);
        if (old === undefined) result.push(withoutSecrets(my));
        // It was taken out there, and changed here.
        else if (!same(old, my)) lost.push(`${at} (${name ?? ""})`);
      }
      return result;
    }
    lost.push(at);
    return other;
  }

  return { tree: blocks(settings, "", [was, mine, now]), lost };
}
