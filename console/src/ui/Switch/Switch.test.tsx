import { expect, test, vi } from "vitest";

import { render, screen, userEvent } from "#test";

import { Switch } from "./Switch";

test("it is a switch, and the space bar turns it", async () => {
  const onChange = vi.fn();
  render(<Switch label="Only what differs" checked onChange={onChange} />);
  const control = screen.getByRole("switch", { name: "Only what differs" });
  expect(control).toBeChecked();
  await userEvent.tab();
  expect(control).toHaveFocus();
  await userEvent.keyboard(" ");
  expect(onChange).toHaveBeenCalledWith(false);
});

test("what it needs is there only while it is on, under its name", () => {
  const nothing = () => undefined;
  const { rerender } = render(
    <Switch label="HTTPS" checked onChange={nothing}>
      <input aria-label="Address" />
    </Switch>,
  );
  expect(screen.getByRole("group", { name: "HTTPS" })).toContainElement(
    screen.getByRole("textbox", { name: "Address" }),
  );
  rerender(
    <Switch label="HTTPS" checked={false} onChange={nothing}>
      <input aria-label="Address" />
    </Switch>,
  );
  expect(screen.queryByRole("textbox")).toBeNull();
});
