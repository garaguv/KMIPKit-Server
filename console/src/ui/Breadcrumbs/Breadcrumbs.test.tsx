import { expect, test } from "vitest";

import { render, screen, userEvent, where, within } from "#test";

import { Breadcrumbs } from "./Breadcrumbs";

test("it says where the page is, and the keyboard goes back to the list", async () => {
  render(<Breadcrumbs items={[{ label: "Objects", to: "/objects" }]} here="payroll 2026" />);
  const nav = screen.getByRole("navigation", { name: "Where this page is" });
  expect(within(nav).getByText("payroll 2026")).toHaveAttribute("aria-current", "page");
  await userEvent.tab();
  await userEvent.keyboard("{Enter}");
  expect(where()).toBe("/objects");
});
