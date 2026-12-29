import { expect, test } from "vitest";

import { canBeTyped, cut, still, visible } from "./visible";

test("what is not seen in a name is written, and the rest stays as it is", () => {
  expect(visible("abc\u202Egnp.exe")).toBe("abc‹U+202E›gnp.exe");
  expect(visible("one\ntwo\tthree\u0000")).toBe("one↵two‹U+0009›three‹U+0000›");
  expect(visible(" a  b ")).toBe("␣a␣␣b␣");
  expect(visible("a\u200Bb\u00A0c\u3164")).toBe("a‹U+200B›b‹U+00A0›c‹U+3164›");
  for (const name of ["payroll 2026", "nómina", "ключ", "مفتاح", "鍵 1"])
    expect(visible(name)).toBe(name);
});

test("a sentence keeps the spaces of its language, and nothing in it turns what is around", () => {
  expect(still("5 PM\u202Fby a\u202Eb")).toBe("5 PM\u202Fby a‹U+202E›b");
});

test("a long name is cut in the middle, and its end is seen", () => {
  const long = `${"a".repeat(300)}-second-key`;
  expect(cut(long)).toHaveLength(64);
  expect(cut(long)).toMatch(/^a+…a?-second-key$/);
  expect(cut("payroll 2026")).toBe("payroll 2026");
});

test("only what is seen whole can be typed", () => {
  expect(canBeTyped("payroll 2026")).toBe(true);
  for (const name of ["", "a\nb", "a ", " a", "a  b", "abc\u202Ed", "a".repeat(65)])
    expect(canBeTyped(name)).toBe(false);
});
