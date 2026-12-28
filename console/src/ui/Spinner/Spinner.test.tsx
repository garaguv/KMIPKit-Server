import { expect, test } from "vitest";

import { render, screen } from "#test";

import { Spinner } from "./Spinner";

test("a screen reader is told what is being waited for", () => {
  render(<Spinner label="Checking the file" />);
  expect(screen.getByRole("status")).toHaveTextContent("Checking the file");
});
