import { useState } from "react";
import { expect, test } from "vitest";

import { expectAccessible, render, screen, userEvent } from "#test";

import { Button } from "../Button/Button";
import { Dialog } from "./Dialog";

function Sample() {
  const [open, setOpen] = useState(false);
  return (
    <>
      <Button
        label="Open"
        onPress={() => {
          setOpen(true);
        }}
      />
      <Dialog
        open={open}
        onClose={() => {
          setOpen(false);
        }}
        title="Details"
        actions={<Button label="Done" />}
      >
        <p>Inside</p>
      </Dialog>
    </>
  );
}

test("the keyboard opens it and Escape closes it, and the focus goes back", async () => {
  const { container } = render(<Sample />);
  expect(screen.queryByText("Inside")).toBeNull();
  await userEvent.tab();
  await userEvent.keyboard("{Enter}");
  expect(screen.getByRole("dialog", { name: "Details" })).toHaveTextContent("Inside");
  expect(screen.getByRole("button", { name: "Done" })).toHaveFocus();
  await expectAccessible(container);
  await userEvent.keyboard("{Escape}");
  expect(screen.queryByRole("dialog")).toBeNull();
  expect(screen.getByRole("button", { name: "Open" })).toHaveFocus();
});

test("its button closes it too", async () => {
  render(<Sample />);
  await userEvent.click(screen.getByRole("button", { name: "Open" }));
  await userEvent.click(screen.getByRole("button", { name: "Close" }));
  expect(screen.queryByRole("dialog")).toBeNull();
});

test("if what opened it goes away after it is closed, one goes on from the title of the page", async () => {
  const page = (open: boolean, isThere: boolean) => (
    <>
      <h1 tabIndex={-1}>The key</h1>
      {isThere && <button type="button">Activate</button>}
      <Dialog open={open} onClose={() => undefined} title="Activate it?">
        <p>Inside</p>
      </Dialog>
    </>
  );
  const { rerender } = render(page(false, true));
  await userEvent.tab();
  rerender(page(true, true));
  rerender(page(false, true));
  expect(screen.getByRole("button", { name: "Activate" })).toHaveFocus();
  // The answer comes later, and with it there is nothing to activate.
  rerender(page(false, false));
  expect(screen.getByRole("heading", { name: "The key" })).toHaveFocus();
});
