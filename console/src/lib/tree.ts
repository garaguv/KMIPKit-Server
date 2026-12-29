import { isPublic } from "./kmip";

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

/** An item of KMIP in the JSON of the standard. The value of a structure is the list of its items. */
interface Item {
  tag: string;
  type?: unknown;
  value: unknown;
}

const isItem = (value: unknown): value is Item =>
  typeof value === "object" &&
  value !== null &&
  "tag" in value &&
  typeof value.tag === "string" &&
  "value" in value;

/**
 * Makes the tree. An item of KMIP is a node with the name of its tag, and not an object with a tag, a type and
 * a value. `secrets` are the tags, or the names of a field, whose value is not given.
 */
export function treeOf(
  value: unknown,
  secrets: ReadonlySet<string>,
  name?: string,
  path = "",
): TreeNode {
  const node = { path, name, type: undefined };
  if (name !== undefined && secrets.has(name)) return { ...node, content: undefined };
  if (isItem(value)) {
    const inside = treeOf(value.value, isPublic(value.tag) ? none : secrets, value.tag, path);
    return { ...inside, type: typeof value.type === "string" ? value.type : undefined };
  }
  if (typeof value !== "object" || value === null) return { ...node, content: String(value) };
  return {
    ...node,
    content: Object.entries(value).map(([key, inside]) =>
      treeOf(inside, secrets, key, `${path}/${key}`),
    ),
  };
}

/** The same JSON as a text to copy, with `<secret>` in the place of each secret, as the server writes it. */
export function textOf(value: unknown, secrets: ReadonlySet<string>): string {
  const without = (it: unknown): unknown => {
    if (Array.isArray(it)) return it.map(without);
    if (typeof it !== "object" || it === null) return it;
    if (isItem(it)) {
      if (isPublic(it.tag)) return it;
      if (secrets.has(it.tag)) return { ...it, value: "<secret>" };
    }
    return Object.fromEntries(
      Object.entries(it).map(([name, inside]) => [
        name,
        secrets.has(name) ? "<secret>" : without(inside),
      ]),
    );
  };
  return JSON.stringify(without(value), null, 2);
}
