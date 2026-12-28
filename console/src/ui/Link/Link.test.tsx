import { expect, test } from "vitest";

import { render, screen, userEvent, where } from "#test";

import { Link } from "./Link";

test("the keyboard follows it to another screen", async () => {
  render(<Link to="/journal">The journal</Link>);
  await userEvent.tab();
  expect(screen.getByRole("link", { name: "The journal" })).toHaveFocus();
  await userEvent.keyboard("{Enter}");
  expect(where()).toBe("/journal");
});

test("what is not a path of the console is not a link", () => {
  render(<Link to="//example.com">example.com</Link>);
  expect(screen.queryByRole("link")).toBeNull();
  expect(screen.getByText("example.com")).toBeInTheDocument();
});
