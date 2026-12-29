import { expect, test } from "vitest";

import { identifierOf, isUuid } from "./identifier";

const id = "6f0c3a52-9d1e-4c7b-8a25-0be3f1d4c960";

test("an identifier is taken as it was pasted: with spaces, in capitals, without its dashes", () => {
  for (const pasted of [
    ` ${id}\n`,
    "6f0c3a52-9d1e-4c7b- 8a25-0be3f1d4c960",
    "6F0C3A529D1E4C7B8A250BE3F1D4C960",
    id.toUpperCase(),
  ]) {
    expect(identifierOf(pasted)).toBe(id);
    expect(isUuid(pasted)).toBe(true);
  }
  expect(identifierOf(" my key ")).toBe("my key");
  expect(isUuid("my key")).toBe(false);
});

test("that of one that is known is as it is there", () => {
  const imported = "6F0C3A529D1E4C7B8A250BE3F1D4C960";
  expect(identifierOf(imported, [{ id: imported }])).toBe(imported);
  expect(identifierOf(id, [{ id: imported }])).toBe(imported);
});
