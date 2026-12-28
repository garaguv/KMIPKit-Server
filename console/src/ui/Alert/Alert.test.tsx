import { expect, test } from "vitest";

import { render, screen } from "#test";

import { Alert } from "./Alert";

test("it says its state with a word", () => {
  render(<Alert tone="danger" title="The backend does not answer." />);
  expect(screen.getByRole("img", { name: "Error" })).toBeInTheDocument();
  expect(screen.queryByRole("alert")).toBeNull();
});

test("what the user made appear is announced", () => {
  render(<Alert tone="warning" title="It was not saved." announce />);
  expect(screen.getByRole("alert")).toHaveTextContent("It was not saved.");
});
