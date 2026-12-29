import { expect, test } from "vitest";

import { type FilterField, readQuery, suggest } from "./filters";

const fields: FilterField[] = [
  { field: "name", word: "name", label: "Name", kind: "text", ops: ["is", "contains", "exists"] },
  { field: "owner", word: "owner", label: "Owner", kind: "text", ops: ["is", "contains"] },
  {
    field: "state",
    word: "state",
    label: "State",
    kind: "choice",
    ops: ["is"],
    choices: [
      { value: "PreActive", label: "Pre-Active", hint: "It waits." },
      { value: "Active", label: "Active" },
    ],
  },
  { field: "length", word: "length", label: "Bits", kind: "number", ops: ["is", "less", "exists"] },
  { field: "initial_date", word: "made", label: "Made", kind: "date", ops: ["before", "after"] },
];
const read = (written: string) => readQuery(written, fields, "text");
const midnight = (year: number, month: number, day: number) =>
  `${new Date(year, month - 1, day).toISOString().slice(0, 19)}Z`;

test.each([
  ["", []],
  ["   ", []],
  ["pay", [["text", "contains", "pay"]]],
  [
    "pay roll",
    [
      ["text", "contains", "pay"],
      ["text", "contains", "roll"],
    ],
  ],
  ['"pay roll"', [["text", "contains", "pay roll"]]],
  ['"a \\"b\\" \\\\ (c)"', [["text", "contains", 'a "b" \\ (c)']]],
  ["not pay", [["text", "does_not_contain", "pay"]]],
  // Alone they are words as any other.
  ["not", [["text", "contains", "not"]]],
  ["and", [["text", "contains", "and"]]],
  [
    "state: Active and owner: app and name: pay*",
    [
      ["state", "is", "Active"],
      ["owner", "contains", "app"],
      ["name", "contains", "pay"],
    ],
  ],
  ["STATE:pre-active,ACTIVE", [["state", "is", "PreActive", "Active"]]],
  ["NOT state : Active", [["state", "is_not", "Active"]]],
  ['name = "pay roll", b', [["name", "is", "pay roll", "b"]]],
  ['name: "*"', [["name", "contains", "*"]]],
  ["name: *", [["name", "exists"]]],
  ["not name: *", [["name", "does_not_exist"]]],
  ["length: 256, 0128", [["length", "is", "256", "128"]]],
  ["length > 255", [["length", "at_least", "256"]]],
  ["length >= 256", [["length", "at_least", "256"]]],
  ["length<=255", [["length", "less", "256"]]],
  ["not length < 256", [["length", "at_least", "256"]]],
  ["made >= 2026-12-01", [["initial_date", "after", midnight(2026, 12, 1)]]],
  ["made > 2026-12-31", [["initial_date", "after", midnight(2027, 1, 1)]]],
  ["made < 2026-12-01T10:00:00Z", [["initial_date", "before", "2026-12-01T10:00:00Z"]]],
  [
    "made: 2026-12-01",
    [
      ["initial_date", "after", midnight(2026, 12, 1)],
      ["initial_date", "before", midnight(2026, 12, 2)],
    ],
  ],
])("%s is read", (written, filters) => {
  expect(read(written)).toEqual(filters.map(([field, op, ...values]) => ({ field, op, values })));
});

test.each([
  ["stat: Active", "field", "stat"],
  ["urn:x", "field", "urn"],
  ["state: Asleep", "value", "Asleep"],
  ["state: Active, Asleep", "value", "Asleep"],
  ["state: *", "value", "*"],
  ["state: ", "no_value", "state:"],
  ["state: Active,", "no_value", "state: Active,"],
  ["state > Active", "sign", "state >"],
  ["name: **", "value", "**"],
  ["length: many", "value", "many"],
  ["length > 1, 2", "value", "2"],
  ["made: yesterday", "value", "yesterday"],
  ["made: 2026-02-31", "value", "2026-02-31"],
  ["not made: 2026-12-01", "value", "made: 2026-12-01"],
  ["(state: Active)", "parenthesis", "("],
  ["state: Active or owner: app", "or", "or"],
  ['name: "pay', "quote", '"pay'],
  [": pay", "sign", ":"],
  ["pay, roll", "sign", ","],
  ["a".repeat(257), "too_long", "a".repeat(257)],
  ["a ".repeat(17), "too_many", "a"],
])("%s cannot be read, and it is said why and where", (written, why, text) => {
  const said = read(written);
  expect(said).toMatchObject({ why, text });
  if (!Array.isArray(said)) expect(written.slice(said.from, said.to)).toBe(text);
});

const signs = { ":": "is", "=": "is whole", ">=": "or more", "<=": "or less" };
/** With the caret at the end. */
const next = (written: string) => {
  const { from, to, items } = suggest(written, written.length, fields, signs);
  return items.map(({ insert }) => written.slice(0, from) + insert + written.slice(to));
};

test("the fields, then the signs of one, and then its values", () => {
  expect(next("")).toEqual(["name", "owner", "state", "length", "made"]);
  expect(next("state: Active and n")).toEqual(["state: Active and name"]);
  // By how a person calls it too.
  expect(next("bi")).toEqual(["length"]);
  expect(next("state")).toEqual(["state: "]);
  expect(next("name ")).toEqual(["name: ", "name = "]);
  expect(next("length")).toEqual(["length: ", "length >= ", "length <= "]);
  expect(next("state: ")).toEqual(["state: PreActive ", "state: Active "]);
  expect(next("state:pre")).toEqual(["state:PreActive "]);
  expect(next("state: Active, pr")).toEqual(["state: Active, PreActive "]);
  // Of any text there is nothing to say, nor inside of quotes.
  expect(next("name: st")).toEqual([]);
  expect(next('"st')).toEqual([]);
  expect(suggest("state: ", 7, fields, signs).items[0]).toMatchObject({ hint: "It waits." });
});
