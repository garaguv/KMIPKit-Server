import { QueryClientProvider } from "@tanstack/react-query";
import { act, render } from "@testing-library/react";
import { vi } from "vitest";

import { newQueryClient } from "../src/api/queries";

/** Draws a hook of #api with nothing around but what it needs, and gives how to see what it said the last time. */
export function drawHook<Said>(hook: () => Said) {
  const client = newQueryClient();
  const seen: { last?: Said } = {};
  function Sample() {
    const said = hook();
    // Read whole: a query draws a component again only for what it reads.
    seen.last = said !== null && typeof said === "object" ? { ...said } : said;
    return null;
  }
  const view = render(
    <QueryClientProvider client={client}>
      <Sample />
    </QueryClientProvider>,
  );
  return {
    client,
    /** What it says now. */
    now: () => seen.last as Said,
    ...view,
  };
}

/** Lets some time go by, in a test with `vi.useFakeTimers()`. */
export const pass = (seconds: number) =>
  act(async () => {
    await vi.advanceTimersByTimeAsync(seconds * 1000);
  });
