import { expect, test } from "vitest";

import { example } from "#test";

import { oneWayOf, oneWaysIn } from "./oneWay";

const { attributes } = example("describeKmip");
const now = Date.parse("2026-12-29T12:00:00Z");
const of = (tag: string, value: Parameters<typeof oneWayOf>[1]) => {
  const described = attributes.find((it) => it.tag === tag);
  if (described === undefined) throw new Error(tag);
  return oneWayOf(described, value, now);
};

test.each([
  ["DeactivationDate", "deactivates"],
  ["ProtectStopDate", "stops"],
  ["ActivationDate", "activates"],
  ["ProcessStartDate", "fixed"],
])("a %s that has come is not undone, and one to come is", (tag, way) => {
  expect(of(tag, "2026-12-29T12:00:00Z")).toBe(way);
  expect(of(tag, new Date(now - 1000))).toBe(way);
  expect(of(tag, "2026-12-29T12:00:01Z")).toBeUndefined();
  expect(of(tag, undefined)).toBeUndefined();
});

test("a yes or no that goes one way, a limit, and what is written once", () => {
  expect(of("Sensitive", true)).toBe("sensitive");
  expect(of("Sensitive", false)).toBeUndefined();
  expect(of("Extractable", false)).toBe("notExtractable");
  expect(of("Extractable", true)).toBeUndefined();
  expect(of("UsageLimits", {})).toBe("limits");
  expect(of("CryptographicUsageMask", ["Encrypt"])).toBe("fixed");
  expect(of("Comment", "x")).toBeUndefined();
});

test("what a request gives is looked at by its tag", () => {
  expect(oneWaysIn(attributes, { NewAttribute: { Sensitive: true } })).toEqual(["sensitive"]);
  expect(oneWaysIn(attributes, {})).toEqual([]);
});
