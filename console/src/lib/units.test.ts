import { expect, test } from "vitest";

import { inUnits } from "./units";

test("a number is written in the largest unit in which it is whole", () => {
  expect(inUnits(900, "duration")).toEqual({ count: 15, unit: "minute" });
  expect(inUnits(90, "duration")).toEqual({ count: 90, unit: "second" });
  expect(inUnits(86_400, "duration")).toEqual({ count: 1, unit: "day" });
  expect(inUnits(1_048_576, "size")).toEqual({ count: 1, unit: "mebibyte" });
  expect(inUnits(1_000_000, "size")).toEqual({ count: 1_000_000, unit: "byte" });
  expect(inUnits(0, "size")).toEqual({ count: 0, unit: "byte" });
});
