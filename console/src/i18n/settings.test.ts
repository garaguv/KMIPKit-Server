import { expect, test } from "vitest";

import { example } from "#test";

import { languages } from "./language";
import type { Names } from "./names";
import { es } from "./names.es";

/** What the page has to say of a setting in a language that is not that of the server. The longer texts stay as they come. */
interface Said {
  id: string;
  title?: string;
  without?: string;
  choices?: { value: string; summary?: string }[];
  known?: { value: string; summary?: string }[];
}

/** Every setting of the contract, wherever it is. */
const found: Said[] = [];
JSON.stringify(example("describeConfiguration"), (_, value: unknown) => {
  if (typeof value === "object" && value !== null && "id" in value) found.push(value as Said);
  return value;
});

const others: Record<string, Names["setting"]> = { es: es.setting };

test("every language but that of the server is looked at", () => {
  expect(languages.map(({ value }) => value).sort()).toEqual(["en", ...Object.keys(others)].sort());
});

test.each(Object.entries(others))("%s says every setting there is, and no other", (_, texts) => {
  const values = ({ choices = [], known = [] }: Said) =>
    [...choices, ...known].filter((it) => it.summary !== undefined).map((it) => it.value);
  const wanted = found.map((it) => [
    it.id,
    {
      summary: true,
      title: it.title !== undefined,
      without: it.without !== undefined,
      values: values(it).sort(),
    },
  ]);
  const has = Object.entries(texts).map(([id, it]) => [
    id,
    {
      summary: it.summary !== undefined,
      title: it.title !== undefined,
      without: it.without !== undefined,
      values: Object.keys(it.values ?? {}).sort(),
    },
  ]);
  expect(Object.fromEntries(has)).toEqual(Object.fromEntries(wanted));
});
