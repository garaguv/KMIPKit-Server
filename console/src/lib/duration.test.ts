import { expect, test } from "vitest";

import { duration } from "./duration";

test("a length is said in the unit that says it best", () => {
  expect([1, 45, 120, 900, 28800].map(duration)).toEqual([
    "1 second",
    "45 seconds",
    "2 minutes",
    "15 minutes",
    "8 hours",
  ]);
});
