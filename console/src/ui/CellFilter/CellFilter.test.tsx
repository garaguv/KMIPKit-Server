import { expect, test, vi } from "vitest";

import { render, screen, userEvent } from "#test";

import { CellFilter } from "./CellFilter";

test("the keyboard reaches the two, and each says what it leaves", async () => {
  const onFilter = vi.fn();
  render(
    <CellFilter what="State: Active" onFilter={onFilter}>
      Active
    </CellFilter>,
  );
  await userEvent.tab();
  expect(screen.getByRole("button", { name: "Only State: Active" })).toHaveFocus();
  await userEvent.keyboard("{Enter}");
  await userEvent.click(screen.getByRole("button", { name: "Without State: Active" }));
  expect(onFilter.mock.calls).toEqual([[true], [false]]);
});
