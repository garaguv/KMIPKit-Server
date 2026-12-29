import { expect, test } from "vitest";

import { example } from "#test";

import { numberOf, perMinute, remember, requestsOf, type Seen } from "./requests";

const metrics = example("getMetrics");

test("what was asked is counted by operation, whatever came of it, and what did not go well apart", () => {
  expect(requestsOf(metrics)).toEqual({
    all: 41_637,
    wrong: 4,
    bars: [
      { label: "Get", value: 30_215 },
      { label: "Sign", value: 5120 },
      { label: "SignatureVerify", value: 5098 },
      { label: "Create", value: 1204 },
    ],
  });
  expect(requestsOf({ ...metrics, items: [] })).toEqual({ all: 0, wrong: 0, bars: [] });
});

test("a metric with no sample is not known, and is not zero", () => {
  expect(numberOf(metrics, "kmipkit_connections_open")).toBe(9);
  const without = { ...metrics, items: metrics.items.map((it) => ({ ...it, samples: [] })) };
  expect(numberOf(without, "kmipkit_connections_open")).toBeUndefined();
});

test("the requests in a minute are those between two answers, and a node that starts again begins again", () => {
  const seen: Seen[] = [
    { at: "2026-12-27T18:20:03Z", node: metrics.node.id, all: 41_600 },
    { at: "2026-12-27T18:20:18Z", node: metrics.node.id, all: 41_630 },
  ];
  expect(perMinute(remember(seen, metrics))).toEqual([
    { at: "2026-12-27T18:20:18Z", value: 120 },
    { at: metrics.at, value: 28 },
  ]);
  expect(remember(seen, { ...metrics, node: { ...metrics.node, id: "another" } })).toHaveLength(1);
});
