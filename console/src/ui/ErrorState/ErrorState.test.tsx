import { expect, test, vi } from "vitest";

import { render, screen, userEvent } from "#test";

import { ErrorState } from "./ErrorState";

test("it says what failed, why and its code, and tries again", async () => {
  const onRetry = vi.fn();
  const error = Object.assign(new Error("No answer."), { code: "unreachable" });
  render(<ErrorState title="Could not load the nodes" error={error} onRetry={onRetry} />);
  const alert = screen.getByRole("alert");
  for (const text of ["Could not load the nodes", "No answer.", "unreachable"]) {
    expect(alert).toHaveTextContent(text);
  }
  await userEvent.tab();
  await userEvent.keyboard("{Enter}");
  expect(onRetry).toHaveBeenCalledOnce();
});
