import { afterEach, beforeEach, expect, test, vi } from "vitest";

import { act, drawHook, example, pass, type Said, serve } from "#test";

import type { Call } from "./calls";
import * as hooks from "./index";
import { calls } from "./schema";

beforeEach(() => {
  vi.useFakeTimers();
});
afterEach(() => {
  vi.useRealTimers();
});

const ids = Object.keys(calls) as Call[];
/** The name of the hook of a call. */
const hookOf = (id: Call) =>
  `use${id.replace(/^(get|list)(?=[A-Z])/, "").replace(/^./, (it) => it.toUpperCase())}`;

test("every call of the contract has its hook", () => {
  expect(ids).toHaveLength(38);
  expect(Object.keys(hooks)).toEqual(expect.arrayContaining(ids.map(hookOf)));
});

// The session has its own tests, and so has what sends KMIP.
const elsewhere = new Set<Call>(["getSession", "signIn", "signOut", "sendKmip"]);

test.each(ids.filter((id) => !elsewhere.has(id)))("the hook of %s asks for it", async (id) => {
  const [method, path] = calls[id];
  const given = path.includes("{") ? "a/b" : undefined;
  const address = `/api/v1${path.replace(/\{\w+\}/, "a%2Fb")}${id === "describeKmip" ? "?version=3.0" : ""}`;
  const answer: unknown = example(id as "listNodes");
  const asked = serve({
    [`${method} ${address}`]: { json: answer },
    "GET /api/v1/status": { json: example("getStatus") },
  });
  const hook = hooks[hookOf(id) as "useClient"];
  const { now } = drawHook(() => hook(given));
  if (method !== "GET") {
    const { mutate } = now() as unknown as { mutate: (input: object) => void };
    act(() => {
      mutate({});
    });
  }
  await pass(1);
  expect(asked.map((it) => `${it.method} ${it.path}`)).toContain(`${method} ${address}`);
  const { data } = now() as { data: unknown };
  const isPaged = data !== null && typeof data === "object" && "pages" in data;
  expect(isPaged ? data.pages : data).toEqual(isPaged ? [answer] : answer);
});

/** A server that has something long to do, and what was asked of it but the status. */
function longTask() {
  const state = {
    status: { ...example("getStatus"), under_way: [] as "comparison"[] },
    run: { ...example("getComparisonRun") } as
      Said | ReturnType<typeof example<"getComparisonRun">>,
  };
  const all = serve({
    "GET /api/v1/status": () => ({ json: state.status }),
    "GET /api/v1/comparison/run": () => ("status" in state.run ? state.run : { json: state.run }),
    "POST /api/v1/comparison/run": { json: example("runComparison") },
  });
  return {
    state,
    asked: () =>
      all.map(({ method, path }) => `${method} ${path}`).filter((it) => !it.endsWith("status")),
  };
}
const look = "GET /api/v1/comparison/run";
const begin = "POST /api/v1/comparison/run";

const draw = () =>
  drawHook(() => ({ run: hooks.useComparisonRun(), begin: hooks.useRunComparison() }));

test("what takes long is under way until the status says that it ended, and then it is asked for once", async () => {
  const { state, asked } = longTask();
  const { now } = draw();
  await pass(1);
  expect(now().run.underWay).toBe(false);

  state.status.under_way = ["comparison"];
  act(() => {
    now().begin.mutate({});
  });
  await pass(1);
  expect(now().run).toMatchObject({ underWay: true, data: { state: "running" } });
  await pass(600);
  expect(now().run.underWay).toBe(true);
  expect(asked()).toEqual([look, begin]);

  state.status.under_way = [];
  await pass(600);
  expect(now().run).toMatchObject({ underWay: false, data: { state: "done" } });
  expect(asked()).toEqual([look, begin, look]);
});

test("one that ended before the status was asked for is known to have ended", async () => {
  const { asked } = longTask();
  const { now } = draw();
  await pass(1);
  act(() => {
    now().begin.mutate({});
  });
  // The first answer of the status is of the same instant here, and does not count.
  await pass(16);
  expect(now().run).toMatchObject({ underWay: false, data: { state: "done" } });
  expect(asked()).toEqual([look, begin, look]);
});

test("one that somebody else asked for is seen too, and a failure is not tried again", async () => {
  const { state, asked } = longTask();
  const { now } = draw();
  await pass(1);
  state.status.under_way = ["comparison"];
  await pass(15);
  expect(now().run.underWay).toBe(true);
  state.status.under_way = [];
  state.run = { status: 503, code: "catalogue_unavailable" };
  await pass(600);
  expect(now().run).toMatchObject({ underWay: false, error: { code: "catalogue_unavailable" } });
  expect(asked()).toEqual([look, look]);
});

test("whether something is under way is said without asking for it", async () => {
  const { state, asked } = longTask();
  state.status.under_way = ["comparison"];
  const { now } = drawHook(() => [hooks.useUnderWay("comparison"), hooks.useUnderWay("adoption")]);
  expect(Object.values(now())).toEqual([false, false]);
  await pass(1);
  expect(Object.values(now())).toEqual([true, false]);
  expect(asked()).toEqual([]);
});
