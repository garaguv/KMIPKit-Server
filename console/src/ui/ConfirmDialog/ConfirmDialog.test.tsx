import { useState } from "react";
import { expect, test, vi } from "vitest";

import { expectAccessible, render, screen, userEvent } from "#test";

import { ConfirmDialog } from "./ConfirmDialog";

function Destroy({ onConfirm }: { onConfirm: () => Promise<void> }) {
  const [open, setOpen] = useState(true);
  return (
    <ConfirmDialog
      open={open}
      onClose={() => {
        setOpen(false);
      }}
      title="Destroy this key?"
      tone="danger"
      name="payments"
      confirmLabel="Destroy"
      onConfirm={onConfirm}
    >
      <p>It cannot be undone.</p>
    </ConfirmDialog>
  );
}

test("a dangerous one is not done until its name is typed whole", async () => {
  const onConfirm = vi.fn(() => Promise.resolve());
  const { container } = render(<Destroy onConfirm={onConfirm} />);
  const button = screen.getByRole("button", { name: "Destroy" });
  expect(screen.getByRole("textbox", { name: "Type payments to go on" })).toHaveFocus();
  await expectAccessible(container);
  await userEvent.keyboard("payment{Enter}");
  expect(button).toBeDisabled();
  expect(onConfirm).not.toHaveBeenCalled();
  await userEvent.keyboard("s{Enter}");
  expect(onConfirm).toHaveBeenCalledOnce();
  await vi.waitFor(() => {
    expect(screen.queryByRole("dialog")).toBeNull();
  });
});

test("if it fails it says why and stays", async () => {
  render(<Destroy onConfirm={() => Promise.reject(new Error("The key is Active."))} />);
  await userEvent.keyboard("payments{Enter}");
  expect(await screen.findByRole("alert")).toHaveTextContent("The key is Active.");
  expect(screen.getByRole("dialog")).toBeInTheDocument();
});

test("if it is closed before it fails, a toast says it", async () => {
  let fail: (why: Error) => void = () => undefined;
  render(<Destroy onConfirm={() => new Promise((_, reject) => (fail = reject))} />);
  await userEvent.keyboard("payments{Enter}{Escape}");
  expect(screen.queryByRole("dialog")).toBeNull();
  fail(new Error("The key is Active."));
  expect(
    await screen.findByText("Destroy this key? It was not done: The key is Active."),
  ).toBeInTheDocument();
});

test("one that is not dangerous has the focus on Cancel, and does nothing with it", async () => {
  const [onConfirm, onClose] = [vi.fn(), vi.fn()];
  render(
    <ConfirmDialog
      open
      onClose={onClose}
      title="Compare?"
      confirmLabel="Compare"
      onConfirm={onConfirm}
    >
      <p>It takes a while.</p>
    </ConfirmDialog>,
  );
  expect(screen.getByRole("button", { name: "Cancel" })).toHaveFocus();
  await userEvent.keyboard("{Enter}");
  expect(onClose).toHaveBeenCalledOnce();
  expect(onConfirm).not.toHaveBeenCalled();
});

test("what a call answers may be given as it comes: it is waited for, and its failure is said", async () => {
  let fail: (why: Error) => void = () => undefined;
  const onClose = vi.fn();
  const change = () => new Promise<{ objects: number }>((_, reject) => (fail = reject));
  render(
    <ConfirmDialog
      open
      onClose={onClose}
      title="Compare?"
      confirmLabel="Compare"
      onConfirm={() => change()}
    >
      <p>It takes a while.</p>
    </ConfirmDialog>,
  );
  const button = screen.getByRole("button", { name: "Compare" });
  await userEvent.click(button);
  expect(button).toHaveAttribute("aria-disabled", "true");
  expect(onClose).not.toHaveBeenCalled();
  fail(new Error("Another is under way."));
  expect(await screen.findByRole("alert")).toHaveTextContent("Another is under way.");
  expect(onClose).not.toHaveBeenCalled();
});
