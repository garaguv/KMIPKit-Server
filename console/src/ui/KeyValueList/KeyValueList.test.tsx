import { expect, test } from "vitest";

import { render, screen, userEvent, waitFor } from "#test";

import { GoTo } from "../GoTo/GoTo";
import { KeyValueList } from "./KeyValueList";

test("each value goes with its name", () => {
  render(
    <KeyValueList
      items={[
        { label: "State", value: "Active" },
        { label: "Length", value: "256 bits" },
      ]}
    />,
  );
  expect(screen.getAllByRole("term").map((it) => it.textContent)).toEqual(["State", "Length"]);
  expect(screen.getAllByRole("definition").map((it) => it.textContent)).toEqual([
    "Active",
    "256 bits",
  ]);
});

test("what there is none of is said, and two may have one name", () => {
  render(
    <KeyValueList
      items={[
        { key: "1", label: "Name", value: "payroll" },
        { key: "2", label: "Name", value: "payroll 2026" },
        { label: "Algorithm", value: null },
      ]}
    />,
  );
  expect(screen.getAllByText("Name")).toHaveLength(2);
  expect(screen.getAllByRole("definition").at(-1)).toHaveTextContent("None");
});

test("one that has a place can be gone to, and the Tab key does not stop at it", async () => {
  const items = [
    { label: "Deepest nesting", path: "limits.max_depth", value: "32" },
    { label: "State", value: "Active" },
  ];
  const { rerender } = render(<KeyValueList items={items} />);
  await userEvent.tab();
  expect(document.body).toHaveFocus();
  rerender(
    <>
      <KeyValueList items={items} />
      <GoTo path="limits.max_depth" />
    </>,
  );
  await waitFor(() => {
    expect(screen.getByText("32").parentElement).toHaveFocus();
  });
  expect(screen.getByText("Active").parentElement).not.toHaveAttribute("tabindex");
});
