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
