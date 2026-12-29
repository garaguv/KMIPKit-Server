import { expect, test } from "vitest";

import { lineOf, nowOf, refusedWithAlarm, remember, type Seen } from "#lib/metrics";
import type { Sentence } from "#lib/sentence";
import { example } from "#test";

import { grown, type Metrics, type Plain, tookOf, within } from "./history";

const metrics = example("getMetrics");
const help = "what it counts" as Sentence;
const requests: Plain = { name: "kmipkit_requests_total", type: "counter", help, samples: [] };
const open: Plain = { name: "kmipkit_connections_open", type: "gauge", help, samples: [] };

const at = (seconds: number) => new Date(Date.UTC(2026, 11, 27, 18, 0, seconds)).toISOString();
const one = (value: number) => [{ labels: {}, value }];

/** What the server says at some seconds, with so many requests and so many connections, `undefined` if it says none. */
const said = (seconds: number, asked: number, connections?: number, id = "a"): Metrics => ({
  at: at(seconds),
  node: { id, started_at: at(0) },
  items: [
    { ...requests, samples: asked === 0 ? [] : one(asked) },
    { ...open, samples: connections === undefined ? [] : one(connections) },
  ],
});
const seen = (...answers: Metrics[]) =>
  answers.reduce<Seen[]>((history, answer) => remember(history, answer), []);

test("a gauge is drawn as it was, and not when nobody knew it", () => {
  expect(lineOf(seen(said(0, 0, 3), said(15, 0), said(30, 0, 5)), open)).toEqual([
    { at: at(0), value: 3 },
    { at: at(30), value: 5 },
  ]);
});

test("a counter is drawn as how much it grew in a minute, however long passed", () => {
  // It has no sample until there is one of it. The page was hidden for two minutes, and asked for nothing.
  expect(lineOf(seen(said(0, 0), said(15, 10), said(135, 30), said(150, 30)), requests)).toEqual([
    { at: at(15), value: 40 },
    { at: at(135), value: 10 },
    { at: at(150), value: 0 },
  ]);
});

test("a node that starts again begins again, and never goes below zero", () => {
  const history = seen(said(0, 500), said(15, 600), said(30, 2, 1, "b"), said(45, 3, 1, "b"));
  expect(history).toHaveLength(2);
  expect(lineOf(history, requests)).toEqual([{ at: at(45), value: 4 }]);
});

test("it remembers an hour and no more", () => {
  const history = seen(...Array.from({ length: 300 }, (_, it) => said(it * 15, it)));
  expect(history).toHaveLength(240);
  expect(history.at(-1)?.at).toBe(at(299 * 15));
});

test("how much a counter grew is of the last minutes, and unknown with one answer alone", () => {
  expect(grown([], requests.name, 300)).toBeUndefined();
  expect(grown(seen(said(0, 5)), requests.name, 300)).toBeUndefined();
  const history = seen(said(0, 5), said(200, 7), said(400, 7), said(600, 8));
  expect(grown(history, requests.name, 300)).toBe(1);
  expect(grown(history, requests.name, 600)).toBe(3);
});

test("only the reasons of the alarm count for it", () => {
  // In the example there are 2 by the limit of a client, and thousands that ended before they said anything.
  expect(remember([], metrics)[0]?.values[refusedWithAlarm]).toBe(2);
});

test("a number is of all the samples or of some, and is not known if there is none", () => {
  expect(nowOf(metrics, "kmipkit_requests_total")).toBe(41_637);
  expect(nowOf(metrics, "kmipkit_comparison_differences", ({ kind }) => kind === "different")).toBe(
    0,
  );
  expect(nowOf(said(0, 0), "kmipkit_connections_open")).toBeUndefined();
  expect(nowOf(metrics, "kmipkit_request_duration_seconds")).toBeUndefined();
  expect(nowOf(metrics, "nothing")).toBeUndefined();
});

test("the bars are what is between two bounds, of all the samples together, with no empty ends", () => {
  const sample = (counts: number[], sum: number) => ({
    labels: {},
    buckets: [0.001, 0.01, 0.1, 1, null].map((up_to, it) => ({ up_to, count: counts[it] ?? 0 })),
    sum,
    count: counts.at(-1) ?? 0,
  });
  expect(tookOf([sample([0, 2, 2, 5, 5], 1), sample([0, 1, 1, 1, 1], 0.5)])).toEqual({
    count: 6,
    sum: 1.5,
    bars: [
      { after: 0.001, upTo: 0.01, count: 3 },
      { after: 0.01, upTo: 0.1, count: 0 },
      { after: 0.1, upTo: 1, count: 3 },
    ],
  });
  expect(tookOf([sample([0, 0, 0, 0, 1], 40)]).bars).toEqual([{ after: 1, upTo: null, count: 1 }]);
  expect(tookOf([])).toEqual({ count: 0, sum: 0, bars: [] });
});

test("in how long half of them ended is the bound where it falls", () => {
  const bars = [
    { after: 0, upTo: 0.001, count: 50 },
    { after: 0.001, upTo: 0.01, count: 45 },
    { after: 0.01, upTo: null, count: 5 },
  ];
  const took = { count: 100, sum: 1, bars };
  expect([0.5, 0.51, 0.95, 0.99].map((part) => within(took, part))).toEqual([
    0.001,
    0.01,
    0.01,
    null,
  ]);
  expect(within({ count: 0, sum: 0, bars: [] }, 0.5)).toBeUndefined();
});
