import { expect, test } from "vitest";

import { render, screen } from "#test";

import { Alert } from "./Alert";

test("it says its state with a word", () => {
  render(<Alert tone="danger" title="The backend does not answer." />);
  expect(screen.getByRole("img", { name: "Error" })).toBeInTheDocument();
  expect(screen.queryByRole("alert")).toBeNull();
});

test("the answer of the screen is large, and what is inside of it is not", () => {
  render(
    <Alert lead tone="danger" title="Not serving">
      <Alert tone="warning" title="The disk is full" />
    </Alert>,
  );
  const look = (name: string) => screen.getByRole("img", { name }).getAttribute("class");
  expect(look("Error")).toContain("large");
  expect(look("Warning")).not.toContain("large");
});

test("what the user made appear is announced", () => {
  render(<Alert tone="warning" title="It was not saved." announce />);
  expect(screen.getByRole("alert")).toHaveTextContent("It was not saved.");
});
