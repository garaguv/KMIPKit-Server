import { isKmipTyped, isPublic, type KmipTyped, type KmipValue } from "./kmip";

const none: ReadonlySet<string> = new Set();

/** What a JSON is made of, as a tree to draw. */
export interface TreeNode {
  /** Where it is in the whole: no other node has it. */
  path: string;
  /** Its name in what it is inside. The whole may have none. */
  name: string | undefined;
  /** The type that KMIP gives it: `Enumeration`. */
  type: string | undefined;
  /** What it says, or what it has inside. `undefined`: it is a secret, and it is not given. */
  content: string | TreeNode[] | undefined;
}

const typed = (value: unknown): value is KmipTyped =>
  typeof value === "object" && value !== null && isKmipTyped(value as KmipValue);

/**
 * Makes the tree. A field that is there several times is so many nodes with its name. `secrets` are the names of the
 * fields whose value is not given.
 */
export function treeOf(
  value: unknown,
  secrets: ReadonlySet<string>,
  name?: string,
  path = "",
): TreeNode {
  const node = { path, name, type: undefined };
  if (name !== undefined && secrets.has(name)) return { ...node, content: undefined };
  if (typed(value)) return { ...treeOf(value.value, secrets, name, path), type: value.type };
  if (typeof value !== "object" || value === null) return { ...node, content: String(value) };
  const hidden = name !== undefined && isPublic(name) ? none : secrets;
  return {
    ...node,
    content: Object.entries(value).flatMap(([key, inside]: [string, unknown]) =>
      Array.isArray(inside) && inside.length > 0
        ? inside.map((one, at) => treeOf(one, hidden, key, `${path}/${key}/${at}`))
        : treeOf(inside, hidden, key, `${path}/${key}`),
    ),
  };
}

/** The same JSON as a text to copy, with `<secret>` in the place of each secret, as the server writes it. */
export function textOf(value: unknown, secrets: ReadonlySet<string>): string {
  const without = (it: unknown): unknown => {
    if (Array.isArray(it)) return it.map(without);
    if (typeof it !== "object" || it === null) return it;
    return Object.fromEntries(
      Object.entries(it).map(([name, inside]) => [
        name,
        isPublic(name) ? inside : secrets.has(name) ? "<secret>" : without(inside),
      ]),
    );
  };
  return JSON.stringify(without(value), null, 2);
}
