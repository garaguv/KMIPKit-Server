import { expect, test, vi } from "vitest";

import { render, screen, userEvent } from "#test";

import { Select } from "./Select";

test("it gives the value that is chosen", async () => {
  const onChange = vi.fn();
  render(
    <Select
      label="State"
      options={[
        { value: "all", label: "Any" },
        { value: "active", label: "Active" },
      ]}
      value="all"
      onChange={onChange}
    />,
  );
  const select = screen.getByRole("combobox", { name: "State" });
  await userEvent.tab();
  expect(select).toHaveFocus();
  await userEvent.selectOptions(select, "Active");
  expect(onChange).toHaveBeenCalledWith("active");
});
