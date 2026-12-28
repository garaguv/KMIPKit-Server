import { expect, test } from "vitest";

import { render, screen, userEvent, where } from "#test";

import { Link } from "../Link/Link";
import { Identifier } from "./Identifier";

const id = "7f1c7f0e-2f0e-4b53-9d1c-1d5a0c3e8a11";

test("a screen reader says it whole and once, and its end is always seen", () => {
  render(<Identifier>{id}</Identifier>);
  expect(screen.getByText(id)).toBeInTheDocument();
  expect(screen.getByTitle(id)).toHaveAttribute("aria-hidden", "true");
  expect(screen.getByText("1d5a0c3e8a11")).toBeInTheDocument();
});

test("a short one has half in each part", () => {
  render(<Identifier>abcde</Identifier>);
  expect(screen.getByText("abc")).toBeInTheDocument();
  expect(screen.getByText("de")).toBeInTheDocument();
});

test("the keyboard goes to its screen, and then to the button that copies it", async () => {
  const user = userEvent.setup();
  render(<Identifier to={`/objects/${id}`}>{id}</Identifier>);
  await user.tab();
  expect(screen.getByRole("link", { name: id })).toHaveFocus();
  await user.tab();
  expect(screen.getByRole("button", { name: `Copy ${id}` })).toHaveFocus();
  await user.keyboard("{Enter}");
  expect(await navigator.clipboard.readText()).toBe(id);
  await user.click(screen.getByRole("link"));
  expect(where()).toBe(`/objects/${id}`);
});

test("inside of a link it has no button", () => {
  render(
    <Link to="/objects/1">
      <Identifier to="/objects/2">{id}</Identifier>
    </Link>,
  );
  expect(screen.getByRole("link", { name: id })).toHaveAttribute("href", "/objects/1");
  expect(screen.queryByRole("button")).toBeNull();
});
