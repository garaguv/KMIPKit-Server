import { expect, test } from "vitest";

import { render, screen } from "#test";

import { ObjectName } from "./ObjectName";

test("it has its name and its identifier, which is the link and can be copied", () => {
  render(<ObjectName id="7" names={["payroll", "wages"]} state="Active" to="/objects/7" />);
  expect(screen.getByText("payroll, wages")).toBeInTheDocument();
  expect(screen.getByRole("link", { name: "7" })).toHaveAttribute("href", "/objects/7");
  expect(screen.getByRole("button", { name: "Copy 7" })).toBeInTheDocument();
});

test("without a name its identifier is what it is called", () => {
  render(<ObjectName id="7" names={[]} />);
  expect(screen.getAllByText("7").length).toBeGreaterThan(0);
  expect(screen.queryByRole("link")).toBeNull();
});
