import { expect, test } from "vitest";

import { render, screen } from "#test";

import { Divider } from "./Divider";

test("a screen reader finds a separator", () => {
  render(<Divider />);
  expect(screen.getByRole("separator")).toBeInTheDocument();
});
