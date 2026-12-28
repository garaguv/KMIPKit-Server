import type { Schemas } from "#api";

/**
 * What a setting is worth, or a block of them: the `ConfigurationValue` of the contract, where a setting may also be
 * there with `undefined`. That is one that was chosen and has nothing written yet: it does not go to the server.
 */
export type Value = string | number | boolean | (Value | undefined)[] | Block;
export interface Block {
  [key: string]: Value | undefined;
}

/** What the server gives in the place of a secret, and takes back: `SecretValue`. */
export const isSecret = (value: Value | undefined): value is Schemas["SecretValue"] & Block =>
  typeof value === "object" &&
  !Array.isArray(value) &&
  value.secret === "set" &&
  typeof value.from === "string";

export const isBlock = (value: Value | undefined): value is Block =>
  typeof value === "object" && !Array.isArray(value) && !isSecret(value);

/** Whether a path is a place, or is inside of it: `clients[1].name` in `clients`. */
export const isIn = (path: string, place: string) =>
  path.startsWith(place) && ["", ".", "["].includes(path.charAt(place.length));

/** The names and the numbers of a path: `clients[1].name` is `clients`, `[1]` and `name`. */
const steps = (path: string) => path.match(/\[\d+\]|[^.[\]]+/g) ?? [];

/** `name` in the block at `path`: nothing is before those at the top of the file. */
export const join = (path: string, name: string) => (path === "" ? name : `${path}.${name}`);

/** What there is at a path. */
export function valueAt(whole: Value | undefined, path: string): Value | undefined {
  return steps(path).reduce<Value | undefined>((value, step) => {
    if (step.startsWith("["))
      return Array.isArray(value) ? value[Number(step.slice(1, -1))] : undefined;
    return isBlock(value) && Object.hasOwn(value, step) ? value[step] : undefined;
  }, whole);
}

/** The same blocks with another value at a path, which goes through no list. */
function put(whole: Block, [step = "", ...rest]: string[], value: Value | undefined): Block {
  const inside = whole[step];
  return {
    ...whole,
    [step]: rest.length === 0 ? value : put(isBlock(inside) ? inside : {}, rest, value),
  };
}

/** What the file says: what the server runs with, and in its place what waits for a restart. */
export const fileOf = ({
  configuration,
  waits_for_a_restart: waits,
}: Pick<Schemas["Configuration"], "configuration" | "waits_for_a_restart">): Block =>
  waits.reduce<Block>(
    (file, { path, value }) => put(file, steps(path), value as Value | undefined),
    configuration,
  );

/** Whether two say the same, in whatever order: a setting with `undefined` is one that is not there. */
export function same(one: Value | undefined, other: Value | undefined): boolean {
  if (one === other) return true;
  if (typeof one !== "object" || typeof other !== "object") return false;
  if (Array.isArray(one) || Array.isArray(other))
    return (
      Array.isArray(one) &&
      Array.isArray(other) &&
      one.length === other.length &&
      one.every((it, at) => same(it, other[at]))
    );
  return Object.keys({ ...one, ...other }).every((key) => same(one[key], other[key]));
}
