import { expect, test } from "vitest";

import { en } from "../texts.en";
import { type TextLimits, wrongIn } from "./kinds";

const t = en.textInput;
const wrong = (text: string, limits: TextLimits) => wrongIn(text, limits, t);

test("an address and a port, with a name or without", () => {
  for (const good of ["0.0.0.0:5696", "[::]:5696", "[2001:db8::7]:1", "127.0.0.1:65535"]) {
    expect(wrong(good, { kind: "ip-address" }), good).toBeUndefined();
    expect(wrong(good, { kind: "address" }), good).toBeUndefined();
  }
  expect(wrong("db.example.com:5696", { kind: "address" })).toBeUndefined();
  expect(wrong("db.example.com:5696", { kind: "ip-address" })).toBe(t.ipAddress);
  for (const bad of ["127.0.0.1", "::1:5696", "[::zz]:1", "300.1.1.1:1", "a b:1", ":5696", "x:"]) {
    expect(wrong(bad, { kind: "address" }), bad).toBe(t.address);
  }
  expect(wrong("127.0.0.1:65536", { kind: "address" })).toBe(t.port);
});

test("a SHA-256, with colons or without, and a path from the root", () => {
  const digits = "5f".repeat(32);
  expect(wrong(digits, { kind: "sha256" })).toBeUndefined();
  expect(wrong("5F:".repeat(31) + "5F", { kind: "sha256" })).toBeUndefined();
  expect(wrong(digits.slice(1), { kind: "sha256" })).toBe(t.sha256(63));
  expect(wrong("5g", { kind: "sha256" })).toBe(t.hexadecimal);
  expect(wrong("/run/x.sock", { kind: "whole-path" })).toBeUndefined();
  expect(wrong("x.sock", { kind: "whole-path" })).toBe(t.wholePath);
});

test("the pattern is of the whole text, and the measure is in bytes", () => {
  expect(wrong("/kmip", { pattern: "^/[!-~]*$" })).toBeUndefined();
  expect(wrong("a/kmip", { pattern: "/[!-~]*" })).toBe(t.pattern);
  // One that has an alternative, and one that a browser would not take as the attribute `pattern`.
  expect(wrong("xb", { pattern: "a|b" })).toBe(t.pattern);
  expect(wrong("product/1.0", { pattern: "^.+/[^/]+$" })).toBeUndefined();
  expect(wrong("ñandú", { maxBytes: 7 })).toBeUndefined();
  expect(wrong("ñandú", { maxBytes: 6 })).toBe(t.tooLong(6, 7));
});

test("an empty text is only that nothing is written", () => {
  expect(wrong("", { kind: "address", pattern: "a", maxBytes: 1 })).toBeUndefined();
});
