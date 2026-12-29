import { expect, test, vi } from "vitest";

import { expectAccessible, render, screen } from "#test";

import { Arrival } from "./Arrival";

test("it comes into view with the focus, once", async () => {
  const seen = vi.spyOn(Element.prototype, "scrollIntoView");
  const page = (text: string) => (
    <>
      <button type="button">Make</button>
      <Arrival label="The key is made">{text}</Arrival>
    </>
  );
  const { container, rerender } = render(page("one"));
  const arrived = screen.getByRole("group", { name: "The key is made" });
  expect(arrived).toHaveFocus();
  // It shows it with a line at its side, and not as what is pressed.
  expect(arrived).toHaveClass(/arrived/);
  expect(seen.mock.contexts).toEqual([arrived]);
  await expectAccessible(container);

  // What changes inside of it takes the focus from nobody.
  screen.getByRole("button", { name: "Make" }).focus();
  rerender(page("two"));
  expect(screen.getByRole("button", { name: "Make" })).toHaveFocus();
  expect(seen).toHaveBeenCalledTimes(1);
});
