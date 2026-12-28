import { useState } from "react";
import { expect, test, vi } from "vitest";

import { render, screen, userEvent, waitFor } from "#test";

import { ConfirmDialog } from "../ConfirmDialog/ConfirmDialog";
import { saveFile } from "./saveFile";

function Take({ ask }: { ask: () => Promise<Uint8Array<ArrayBuffer>> }) {
  const [open, setOpen] = useState(true);
  return (
    <ConfirmDialog
      open={open}
      onClose={() => {
        setOpen(false);
      }}
      title="Take the key out?"
      confirmLabel="Save the file"
      onConfirm={async () => {
        saveFile("payroll.bin", await ask());
      }}
    >
      <p>Whoever has the file has the key.</p>
    </ConfirmDialog>
  );
}

/** What was saved, by its name. */
function saved() {
  const files = new Map<string, Blob>();
  let last: Blob;
  URL.createObjectURL = (it) => {
    last = it as Blob;
    return "blob:1";
  };
  URL.revokeObjectURL = vi.fn();
  vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(function click(
    this: HTMLAnchorElement,
  ) {
    files.set(this.download, last);
  });
  return files;
}

test("what is asked for in a ConfirmDialog is saved when it comes, and the dialog closes", async () => {
  const files = saved();
  render(<Take ask={() => Promise.resolve(Uint8Array.of(0, 255))} />);
  await userEvent.click(screen.getByRole("button", { name: "Save the file" }));
  await waitFor(() => {
    expect(screen.queryByRole("dialog")).toBeNull();
  });
  expect([...files.keys()]).toEqual(["payroll.bin"]);
  expect([...new Uint8Array((await files.get("payroll.bin")?.arrayBuffer()) ?? [])]).toEqual([
    0, 255,
  ]);
});

test("if it does not come, nothing is saved and the dialog says why", async () => {
  const files = saved();
  render(<Take ask={() => Promise.reject(new Error("It is Sensitive."))} />);
  await userEvent.click(screen.getByRole("button", { name: "Save the file" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("It is Sensitive.");
  expect(files.size).toBe(0);
});
