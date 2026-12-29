import { afterEach, beforeEach, expect, test, vi } from "vitest";

import { act, fireEvent, render, screen } from "#test";

import { Live } from "./Live";

beforeEach(() => {
  vi.useFakeTimers();
});
afterEach(() => {
  vi.useRealTimers();
});

const press = (name: string) => {
  fireEvent.click(screen.getByRole("button", { name }));
};

test("how old it is goes on, and it is stopped and brought by hand", () => {
  const [onPause, refetch] = [vi.fn(), vi.fn()];
  const answer = { isFetching: false, refetch };
  const live = { at: Date.now(), state: "on" as const, onPause };
  const { rerender } = render(<Live live={live} answer={answer} />);
  act(() => {
    vi.advanceTimersByTime(3000);
  });
  expect(screen.getByText("Updated 3 seconds ago")).toBeInTheDocument();
  // It is in nothing that speaks at each second.
  expect(screen.queryByRole("status")).toBeNull();
  press("Stop updating it by itself");
  press("Refresh");
  rerender(<Live live={{ ...live, state: "paused" }} answer={answer} />);
  press("Update it by itself again");
  expect(onPause.mock.calls).toEqual([[true], [false]]);
  expect(refetch).toHaveBeenCalledOnce();
});
