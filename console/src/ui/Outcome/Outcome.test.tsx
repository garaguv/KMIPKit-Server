import { expect, test } from "vitest";

import { render, screen } from "#test";

import { Outcome } from "./Outcome";

test("that it went well is a word, and that it did not has its state and why", () => {
  const { container, rerender } = render(<Outcome>success</Outcome>);
  expect(container.querySelector("svg")).toBeNull();
  rerender(<Outcome>failed: PermissionDenied</Outcome>);
  expect(container.querySelector("svg")).not.toBeNull();
  expect(screen.getByText("PermissionDenied")).toHaveAttribute("lang", "en");
  // What says nothing of how it ended is shown as it is.
  rerender(<Outcome>42 lines</Outcome>);
  expect(screen.getByText("42 lines")).toBeInTheDocument();
});
