import type { Filters, Schemas } from "#api";
import { denied, eachOnce, type FilterField, longestValue } from "#lib/filters";
import type { Filtered, PinnedFilter } from "#ui";

type Asked = Schemas["ObjectFilter"];
type Field = Asked["field"];

const types = [
  "Certificate",
  "CertificateRequest",
  "OpaqueObject",
  "PGPKey",
  "PrivateKey",
  "PublicKey",
  "SecretData",
  "SplitKey",
  "SymmetricKey",
] as const;

/** In the order in which an object goes through them: those of table 604 of KMIP 3.0. */
const states = [
  "PreActive",
  "Active",
  "Deactivated",
  "Compromised",
  "Destroyed",
  "DestroyedCompromised",
] as const satisfies Schemas["State"][];

/** The bits of the *Cryptographic Usage Mask*, as the standard writes them, but those that nothing here has. */
const usages = [
  "Encrypt",
  "Decrypt",
  "Sign",
  "Verify",
  "MACGenerate",
  "MACVerify",
  "WrapKey",
  "UnwrapKey",
  "DeriveKey",
  "KeyAgreement",
  "CertificateSign",
  "CRLSign",
  "Authenticate",
  "Export",
];

/** What the page says of each, in its language. */
export interface Words {
  label: Readonly<Record<Field, string>>;
  yes: string;
  no: string;
  type: (name: string) => string;
  state: (name: string) => string;
  means: (name: string) => string;
}

/** What is known of the server, to be offered: any other may be written too. */
export interface Known {
  tenants: readonly string[];
  algorithms: readonly string[];
}

const same = (values: readonly string[]) => values.map((value) => ({ value, label: value }));

/** What the list may be filtered by, in the order in which it is offered. The tenant, where there are several. */
export function fieldsOf(words: Words, { tenants, algorithms }: Known): FilterField<Field>[] {
  const { label } = words;
  const whole = ["is", "is_not"] as const;
  const part = ["contains", "does_not_contain"] as const;
  const there = ["exists", "does_not_exist"] as const;
  return [
    { field: "text", word: "any", label: label.text, kind: "text", ops: part },
    {
      field: "name",
      word: "name",
      label: label.name,
      kind: "text",
      ops: [...part, ...whole, ...there],
    },
    {
      field: "object_type",
      word: "type",
      label: label.object_type,
      kind: "choice",
      ops: whole,
      choices: types.map((value) => ({ value, label: words.type(value), hint: value })),
    },
    {
      field: "state",
      word: "state",
      label: label.state,
      kind: "choice",
      ops: whole,
      choices: states.map((value) => ({
        value,
        label: words.state(value),
        hint: words.means(value),
      })),
    },
    {
      field: "owner",
      word: "owner",
      label: label.owner,
      kind: "text",
      ops: [...whole, ...part],
    },
    ...(tenants.length === 0
      ? []
      : [
          {
            field: "tenant",
            word: "tenant",
            label: label.tenant,
            kind: "text",
            ops: [...whole, ...part],
            choices: same(tenants),
          } satisfies FilterField<Field>,
        ]),
    {
      field: "algorithm",
      word: "algorithm",
      label: label.algorithm,
      kind: "text",
      ops: [...whole, ...there],
      choices: same(algorithms),
    },
    {
      field: "length",
      word: "length",
      label: label.length,
      kind: "number",
      ops: [...whole, "at_least", "less", ...there],
    },
    {
      field: "usage",
      word: "usage",
      label: label.usage,
      kind: "choice",
      ops: [...whole, ...there],
      choices: same(usages),
    },
    {
      field: "initial_date",
      word: "made",
      label: label.initial_date,
      kind: "date",
      ops: ["after", "before"],
    },
    {
      field: "key_gone",
      word: "gone",
      label: label.key_gone,
      kind: "choice",
      ops: ["is"],
      choices: [
        { value: "true", label: words.yes },
        { value: "false", label: words.no },
      ],
    },
    { field: "id", word: "id", label: label.id, kind: "text", ops: [...part, ...whole] },
  ];
}

/** Those that an address may have by their name, for one value: other screens send here with them. */
const alone = [
  "name",
  "object_type",
  "state",
  "owner",
  "tenant",
  "algorithm",
  "length",
  "usage",
  "key_gone",
] as const satisfies Field[];

const known: readonly string[] = [...alone, "text", "id", "initial_date"] satisfies Field[];

function isFilter(it: unknown): it is PinnedFilter {
  if (typeof it !== "object" || it === null) return false;
  const { field, op, values } = it as Readonly<Partial<Record<string, unknown>>>;
  return (
    typeof field === "string" &&
    known.includes(field) &&
    typeof op === "string" &&
    Object.hasOwn(denied, op) &&
    Array.isArray(values) &&
    values.every((value) => typeof value === "string" && value.length <= 2 * longestValue)
  );
}

/** The filters that a text of an address is, or `undefined` if it is none. */
function read(text: string): PinnedFilter[] | undefined {
  try {
    const all: unknown = JSON.parse(text);
    return Array.isArray(all) && all.every(isFilter)
      ? all.map(({ field, op, values, off }) => ({
          field,
          op,
          values,
          ...(off === true && { off }),
        }))
      : undefined;
  } catch {
    return undefined;
  }
}

/** What the page itself refuses of an address, for `NotTaken`. Of the rest the server says it. */
export const taken = {
  filter: (text: string) => read(text) !== undefined,
  length: (text: string) => /^\d+$/.test(text),
  object_type: types,
  state: states,
  key_gone: ["true"],
};

/** By what the list of an address is filtered. What cannot be a filter is as if it were not there. */
export function filteredIn(address: URLSearchParams): Filtered {
  const byName = alone.flatMap((field): PinnedFilter[] => {
    const value = address.get(field);
    if (value === null || value === "") return [];
    const takes = field in taken ? taken[field as keyof typeof taken] : undefined;
    const isTaken =
      takes === undefined ||
      (typeof takes === "function" ? takes(value) : (takes as readonly string[]).includes(value));
    // A name that somebody wrote in "Go to" is a part of one, as in the bar.
    return isTaken ? [{ field, op: field === "name" ? "contains" : "is", values: [value] }] : [];
  });
  return {
    query: address.get("query") ?? "",
    filters: eachOnce([...byName, ...(read(address.get("filter") ?? "[]") ?? [])]),
  };
}

/** The address of a list that is filtered so, in the place of its own. */
export function addressOf(address: URLSearchParams, { query, filters }: Filtered): URLSearchParams {
  const next = new URLSearchParams(address);
  for (const name of [...alone, "query", "filter"]) next.delete(name);
  if (query !== "") next.set("query", query);
  if (filters.length > 0) next.set("filter", JSON.stringify(filters));
  return next;
}

/** What the server is asked for these: with none, nothing is said of them. */
export const askedFor = (filters: readonly { field: string }[]): Filters<"listObjects"> =>
  filters.length === 0 ? {} : { filter: JSON.stringify(filters) };
