import { expect, test } from "vitest";

import { formatsIn } from "./format";

const [en, es] = [formatsIn("en"), formatsIn("es")];
/** The spaces that do not break are spaces here. */
const plain = (text: string) => text.replace(/\s/g, " ");

test("a number and its thing agree, in each language", () => {
  const keys = { one: "key", other: "keys" };
  expect([0, 1, 2, 1200].map((it) => en.count(it, keys))).toEqual([
    "0 keys",
    "1 key",
    "2 keys",
    "1,200 keys",
  ]);
  const claves = { one: "clave", many: "de claves", other: "claves" };
  expect([0, 1, 2, 12000, 1_000_000].map((it) => es.count(it, claves))).toEqual([
    "0 claves",
    "1 clave",
    "2 claves",
    "12.000 claves",
    "1.000.000 de claves",
  ]);
  expect(es.count(1_000_000, { other: "claves" })).toBe("1.000.000 claves");
});

test("a length of time is said in the unit that says it best", () => {
  expect([1, 45, 120, 900, 28800, 259_200].map(en.duration)).toEqual([
    "1 second",
    "45 seconds",
    "2 minutes",
    "15 minutes",
    "8 hours",
    "3 days",
  ]);
  expect([1, 120, 28800].map(es.duration)).toEqual(["1 segundo", "2 minutos", "8 horas"]);
});

test("a size is said in the unit that says it best", () => {
  expect([0, 1, 999, 1000, 2_500_000, 3e15].map((it) => plain(en.size(it)))).toEqual([
    "0 bytes",
    "1 byte",
    "999 bytes",
    "1 kB",
    "2.5 MB",
    "3,000 TB",
  ]);
  expect(plain(es.size(2_500_000))).toBe("2,5 MB");
});

test("an instant says its zone, and a number is that of the language", () => {
  expect(en.dateTime("2026-12-27T18:20:33Z")).toMatch(/2026.*(GMT|UTC|[A-Z]{3,4})/);
  expect(es.dateTime("2026-12-27T18:20:33Z")).toMatch(/dic.*2026/);
  expect([en.number(1234567), es.number(1234567)]).toEqual(["1,234,567", "1.234.567"]);
});
