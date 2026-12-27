import { expect, test } from "vitest";

import { render, screen } from "#test";

import { Badge } from "./Badge";

test("it says its word", () => {
  render(<Badge label="AES" tone="accent" />);
  expect(screen.getByText("AES")).toBeInTheDocument();
});
