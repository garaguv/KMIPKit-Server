import { expect, test } from "vitest";

import { isBackwards, isInstant } from "./dates";

test("a range that ends before it begins, and what is no instant", () => {
  const [early, late] = ["2026-12-01T00:00:00Z", "2026-12-02T00:00:00Z"];
  expect(isBackwards(late, early)).toBe(true);
  expect(isBackwards(early, late)).toBe(false);
  expect(isBackwards(early, early)).toBe(false);
  expect(isBackwards(late, undefined)).toBe(false);
  expect(isInstant(early)).toBe(true);
  expect(isInstant("yesterday")).toBe(false);
});
