import { expect, test } from "vitest";

import { example } from "#test";

import { requestsOf } from "./requests";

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
