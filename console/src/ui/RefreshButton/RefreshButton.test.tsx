import { expect, test, vi } from "vitest";

import { render, screen, userEvent } from "#test";

import { RefreshButton } from "./RefreshButton";

test("it asks again, and not twice at a time", async () => {
  const refetch = vi.fn();
  const { rerender } = render(<RefreshButton answer={{ isFetching: false, refetch }} />);
  await userEvent.click(screen.getByRole("button", { name: "Refresh" }));
  expect(refetch).toHaveBeenCalledOnce();
  rerender(<RefreshButton answer={{ isFetching: true, refetch }} />);
  await userEvent.keyboard("{Enter}");
  expect(refetch).toHaveBeenCalledOnce();
});
