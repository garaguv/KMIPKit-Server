import { expect, test } from "vitest";

import { render, screen } from "#test";

import { Progress } from "./Progress";

test("it says how far it is, and never that it ended before it did", () => {
  render(<Progress label="Checking" value={48212} max={48213} hint="48,212 of 48,213 lines" />);
  const bar = screen.getByRole("progressbar", { name: "Checking" });
  expect(bar).toHaveAttribute("value", String(48212 / 48213));
  expect(screen.getByText("99%")).toBeInTheDocument();
  expect(screen.getByText("48,212 of 48,213 lines")).toBeInTheDocument();
});

test.each([undefined, null, 0])(
  "when nobody knows how much there is it has no number: %s",
  (max) => {
    render(<Progress label="Comparing" value={3} max={max} />);
    expect(screen.getByRole("progressbar", { name: "Comparing" })).not.toHaveAttribute("value");
    expect(screen.queryByText(/%/)).toBeNull();
  },
);
