import { expect, test } from "vitest";

import { render, screen } from "#test";

import { NotYet } from "./NotYet";

test("it is one sentence, and no alert", () => {
  render(<NotYet />);
  expect(screen.getByText("This server does not do this yet.")).toBeInTheDocument();
  expect(screen.queryByRole("alert")).toBeNull();
});
