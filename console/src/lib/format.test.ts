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

test("a length of time under a second is said in milliseconds", () => {
  expect([0, 0.0005, 0.0041, 0.25, 2.5].map(en.duration)).toEqual([
    "0 seconds",
    "0.5 milliseconds",
    "4.1 milliseconds",
    "250 milliseconds",
    "2.5 seconds",
  ]);
});

test("in a chart a length of time is short", () => {
  expect([0.0005, 0.25, 10].map((it) => plain(en.brief(it)))).toEqual([
    "0.5 ms",
    "250 ms",
    "10 sec",
  ]);
  expect(plain(es.brief(0.0025))).toBe("2,5 ms");
});

test("how far an instant is, before and after", () => {
  const now = Date.parse("2026-12-27T18:20:33Z");
  const ago = (seconds: number) => en.ago(new Date(now - seconds * 1000).toISOString(), now);
  const day = 86_400;
  expect([0, 4, -4].map(ago)).toEqual(["now", "now", "now"]);
  expect([30, 180, 7200, 30 * 3600, 3 * day, 90 * day, 800 * day].map(ago)).toEqual([
    "30 seconds ago",
    "3 minutes ago",
    "2 hours ago",
    "30 hours ago",
    "3 days ago",
    "3 months ago",
    "2 years ago",
  ]);
  expect([-30, -7200].map(ago)).toEqual(["in 30 seconds", "in 2 hours"]);
  expect(es.ago("2026-12-27T18:17:33.904417Z", now)).toBe("hace 3 minutos");
});

test("a part of the whole", () => {
  expect([en.percent(0), en.percent(0.374), plain(es.percent(1))]).toEqual(["0%", "37%", "100 %"]);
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

test("the value of a setting is said exactly, in the largest unit that does", () => {
  const said = [900, 90, 86_400, 2_678_400].map((it) => en.exact(it, "duration"));
  expect(said).toEqual(["15 minutes", "90 seconds", "1 day", "31 days"]);
  expect([1, 65_536, 1_048_576, 1_000_000].map((it) => plain(en.exact(it, "size")))).toEqual([
    "1 byte",
    "64 KiB",
    "1 MiB",
    "1,000,000 bytes",
  ]);
  expect(en.exact(4096, "integer")).toBe("4,096");
  expect([es.exact(900, "duration"), plain(es.exact(2048, "size"))]).toEqual([
    "15 minutos",
    "2 KiB",
  ]);
});

test("an instant says its zone, and a number is that of the language", () => {
  expect(en.dateTime("2026-12-27T18:20:33Z")).toMatch(/2026.*(GMT|UTC|[A-Z]{3,4})/);
  expect(es.dateTime("2026-12-27T18:20:33Z")).toMatch(/dic.*2026/);
  expect([en.number(1234567), es.number(1234567)]).toEqual(["1,234,567", "1.234.567"]);
});

test("the day of an instant says in whose time it is, and its time is alone", () => {
  const instant = "2026-12-27T12:20:32.904417Z";
  expect(en.day(instant)).toMatch(/^Sunday, December 27, 2026 \(.+\)$/);
  expect(es.day(instant)).toMatch(/^domingo, 27 de diciembre de 2026 \(.+\)$/);
  expect(plain(en.time(instant))).toMatch(/^\d{1,2}:\d0:32 [AP]M$/);
});

test("some words go one after another, as each language joins them", () => {
  expect(en.list(["read", "use"])).toBe("read and use");
  expect(es.list(["leer", "usar", "destruir"])).toBe("leer, usar y destruir");
  expect(es.list(["leer", "importar"])).toBe("leer e importar");
});
