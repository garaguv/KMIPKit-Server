import { QueryClientProvider } from "@tanstack/react-query";
import { afterEach, beforeEach, expect, test, vi } from "vitest";

import { act, renderAlone, type Said, serve } from "#test";

import { newQueryClient, useAction, useAnswer, useWatched } from "./queries";

beforeEach(() => {
  vi.useFakeTimers();
});
afterEach(() => {
  vi.useRealTimers();
});

const pass = (seconds: number) => act(() => vi.advanceTimersByTimeAsync(seconds * 1000));

/** Draws a hook with a client of its own, and gives how to see what it says. */
function use<Result extends object>(hook: () => Result) {
  const client = newQueryClient();
  const seen: { last?: Result } = {};
  function Sample() {
    // Read whole: a query draws a component again only for what it reads.
    seen.last = { ...hook() };
    return null;
  }
  const view = renderAlone(
    <QueryClientProvider client={client}>
      <Sample />
    </QueryClientProvider>,
  );
  return { client, seen, ...view };
}

const failed: Said = { status: 503, code: "catalogue_unavailable" };

test("an answer is asked for once: a failure is not tried again, and time and the window ask nothing", async () => {
  const asked = serve({ "GET /api/v1/objects": failed });
  const { seen } = use(() => useAnswer("/api/v1/objects"));
  await pass(1);
  expect(seen.last?.error?.code).toBe("catalogue_unavailable");
  await act(async () => {
    window.dispatchEvent(new Event("visibilitychange"));
    window.dispatchEvent(new Event("online"));
    await vi.advanceTimersByTimeAsync(3_600_000);
  });
  expect(asked).toHaveLength(1);
});

test("what to ask for may not be known yet", async () => {
  const asked = serve({});
  use(() => useAnswer(undefined));
  await pass(1);
  expect(asked).toHaveLength(0);
});

test("one of the three that may be is asked again on its timer, also after a failure", async () => {
  let said: Said = { json: { serving: true } };
  const asked = serve({ "GET /api/v1/status": () => said });
  const { seen } = use(() => useWatched<{ serving: boolean }>("status"));
  await pass(1);
  expect(seen.last?.data).toEqual({ serving: true });
  said = failed;
  await pass(15);
  expect(seen.last?.error?.code).toBe("catalogue_unavailable");
  expect(seen.last?.data).toEqual({ serving: true });
  said = { json: { serving: false } };
  await pass(15);
  expect(seen.last?.data).toEqual({ serving: false });
  expect(asked).toHaveLength(3);
});

test("an action is never done twice, and what it was given is forgotten", async () => {
  const action = vi.fn(() => Promise.reject(new Error("No.")));
  const { seen, client, unmount } = use(() => useAction(action));
  act(() => {
    seen.last?.mutate("a text");
  });
  await pass(3600);
  expect(action).toHaveBeenCalledOnce();
  unmount();
  await pass(1);
  expect(client.getMutationCache().getAll()).toEqual([]);
});
