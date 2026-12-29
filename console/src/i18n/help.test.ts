import { expect, test } from "vitest";

import { example } from "#test";

import { type Help, onlyItsName, type Said, type SettingHelp } from "./help";
import { en } from "./help.en";
import { es } from "./help.es";
import { languages } from "./language";

/** Every help of the examples of the contract, in English, by where it is in `Help`. */
const server = new Map<string, string>();

const kmip = example("describeKmip");
const add = (key: string, summary: string | null | undefined) => {
  if (summary && !onlyItsName(key, summary)) server.set(`kmip ${key}`, summary);
};
const addFields = (
  of: string,
  fields: readonly { tag: string | null; summary?: string | null }[],
) => {
  for (const { tag, summary } of fields) add(`${of}.${tag ?? "@object"}`, summary);
};
for (const { name, summary, request, response } of kmip.operations) {
  add(name, summary);
  addFields(`${name}.request`, request);
  addFields(`${name}.response`, response);
}
addFields("@attributes", kmip.attributes);
for (const [name, fields] of Object.entries(kmip.structures)) addFields(name, fields);

const parts = ["title", "summary", "description", "warning", "without"] as const;
/** Every setting of the contract, wherever it is. */
JSON.stringify(example("describeConfiguration"), (_, value: unknown) => {
  if (typeof value !== "object" || value === null || !("id" in value)) return value;
  const it = value as Partial<Record<(typeof parts)[number], string>> & {
    id: string;
    choices?: { value: string; summary?: string }[];
    known?: { value: string; summary?: string }[];
  };
  for (const part of parts) {
    const text = it[part];
    if (text !== undefined) server.set(`setting ${it.id} ${part}`, text);
  }
  for (const { value: name, summary } of [...(it.choices ?? []), ...(it.known ?? [])])
    if (summary !== undefined) server.set(`setting ${it.id} = ${name}`, summary);
  return value;
});

/** What the page says of its own, by the same names. */
const saidBy = (help: Help) =>
  new Map<string, Said>([
    ...Object.entries(help.kmip).map(([key, said]) => [`kmip ${key}`, said] as const),
    ...Object.entries(help.setting).flatMap(([id, it]: [string, SettingHelp]) => [
      ...parts.flatMap((part) => {
        const said = it[part];
        return said === undefined ? [] : [[`setting ${id} ${part}`, said] as const];
      }),
      ...Object.entries(it.values ?? {}).map(
        ([name, said]) => [`setting ${id} = ${name}`, said] as const,
      ),
    ]),
  ]);

const english = saidBy(en);
const others = { es };

/** Those that are of a text that the server does not say, or not any more. */
const old = (said: ReadonlyMap<string, Said>) =>
  [...said].filter(([key, [from]]) => server.get(key) !== from).map(([key]) => key);

test("every language but that of the server is looked at", () => {
  expect(languages.map(({ value }) => value).sort()).toEqual(["en", ...Object.keys(others)].sort());
});

test("what the page says in English is in the place of what the server says", () => {
  expect(server.size).toBeGreaterThan(600);
  expect(old(english)).toEqual([]);
});

test.each(Object.entries(others))("%s has every help there is, and no other", (_, help) => {
  const said = saidBy(help);
  // What is not shown in English is not in any language.
  const lacks = [...server].filter(
    ([key, text]) => said.get(key)?.[0] !== text && english.get(key)?.[1] !== "",
  );
  expect(Object.fromEntries(lacks)).toEqual({});
  expect(old(said)).toEqual([]);
  expect([...said].filter(([, [, page]]) => page === "")).toEqual([]);
});
