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
