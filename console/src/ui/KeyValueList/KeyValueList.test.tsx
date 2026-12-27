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
