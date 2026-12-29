import { expect, test } from "vitest";

import { render, screen } from "#test";

import { NotTaken } from "./NotTaken";

const takes = { state: ["Active"], length: (text: string) => /^\d+$/.test(text) };

test("what the page does not take of its address is said, with what it is", () => {
  render(<NotTaken takes={takes} />, { at: "/objects?state=active&length=many&other=1" });
  expect(screen.getByRole("alert")).toHaveTextContent(
    "The address asks for something that this page does not take, and it is left out: state=active, length=many",
  );
});

test("with nothing wrong there is nothing", () => {
  render(<NotTaken takes={takes} />, { at: "/objects?state=Active&length=" });
  expect(screen.queryByRole("alert")).toBeNull();
});
