import { expect, test, vi } from "vitest";

import { render, screen, userEvent } from "#test";

import { CheckboxGroup } from "./CheckboxGroup";

const options = ["Create", "Get", "Query"].map((it) => ({ value: it, label: it }));

test("what there was stays in its order, and what is new goes at the end", async () => {
  const onChange = vi.fn();
  render(
    <CheckboxGroup
      label="Operations"
      options={options}
      value={["Query", "Create"]}
      onChange={onChange}
    />,
  );
  expect(screen.getByRole("group", { name: "Operations" })).toHaveTextContent("2 chosen of 3");
  await userEvent.click(screen.getByRole("checkbox", { name: "Get" }));
  expect(onChange).toHaveBeenLastCalledWith(["Query", "Create", "Get"]);
  await userEvent.click(screen.getByRole("checkbox", { name: "Query" }));
  expect(onChange).toHaveBeenLastCalledWith(["Create"]);
});

test("one that nobody foresaw is seen, and is not lost", async () => {
  const onChange = vi.fn();
  render(
    <CheckboxGroup label="Operations" options={options} value={["Other"]} onChange={onChange} />,
  );
  expect(screen.getByRole("checkbox", { name: "Other" })).toBeChecked();
  await userEvent.click(screen.getByRole("checkbox", { name: "Get" }));
  expect(onChange).toHaveBeenLastCalledWith(["Other", "Get"]);
});
