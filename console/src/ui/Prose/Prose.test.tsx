import { expect, test } from "vitest";

import { render, screen } from "#test";

import { Prose } from "./Prose";

test("an empty line begins a paragraph, and backticks a code", () => {
  render(<Prose fromServer>{"One with `a.b`\nand `c`.\n\n\nTwo.\n"}</Prose>);
  const [one, two] = screen.getAllByRole("paragraph");
  expect(one?.textContent).toBe("One with a.b\nand c.");
  expect(one).toHaveAttribute("lang", "en");
  expect(two?.textContent).toBe("Two.");
  expect(screen.getAllByRole("code").map((it) => it.textContent)).toEqual(["a.b", "c"]);
});

test("no other mark means anything, and a backtick alone is a backtick", () => {
  render(<Prose>{"A `single one, **bold** and <b>this</b>"}</Prose>);
  expect(screen.getByRole("paragraph").textContent).toBe("A `single one, **bold** and <b>this</b>");
  expect(screen.queryByRole("code")).toBeNull();
});
