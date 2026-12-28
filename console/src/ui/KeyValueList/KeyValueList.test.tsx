import { expect, test } from "vitest";

import { render, screen } from "#test";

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
