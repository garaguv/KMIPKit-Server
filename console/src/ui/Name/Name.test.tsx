import { expect, test } from "vitest";

import { render, screen } from "#test";

import { Name } from "./Name";

test("what is not seen in it is written, apart from what is around", () => {
  render(<Name>{"abc\u202Egnp.exe"}</Name>);
  expect(screen.getByText("abc‹U+202E›gnp.exe").tagName).toBe("BDI");
});

test("a long one is cut, with the whole in its tooltip, unless it is asked for whole", () => {
  const long = "k".repeat(300);
  const { rerender } = render(<Name>{long}</Name>);
  expect(screen.getByTitle(long).textContent).toHaveLength(64);
  rerender(<Name whole>{long}</Name>);
  expect(screen.getByText(long)).toBeInTheDocument();
});
