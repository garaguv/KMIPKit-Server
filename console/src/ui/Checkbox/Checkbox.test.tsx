import { expect, test, vi } from "vitest";

import { render, screen, userEvent } from "#test";

import { Checkbox } from "./Checkbox";

test("the space bar and its label check it", async () => {
  const onChange = vi.fn();
  render(<Checkbox label="All" hint="Those too." checked={false} onChange={onChange} />);
  const checkbox = screen.getByRole("checkbox", { name: "All" });
  expect(checkbox).toHaveAccessibleDescription("Those too.");
  await userEvent.tab();
  expect(checkbox).toHaveFocus();
  await userEvent.keyboard(" ");
  await userEvent.click(screen.getByText("All"));
  expect(onChange.mock.calls).toEqual([[true], [true]]);
});
