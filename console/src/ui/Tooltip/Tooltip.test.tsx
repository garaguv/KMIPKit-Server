import { expect, test } from "vitest";

import { expectAccessible, render, screen, userEvent, where } from "#test";

import { Tooltip } from "./Tooltip";

const sample = <Tooltip hint="No object has it.">unknown</Tooltip>;

test("the focus shows it, Escape hides it, and it describes its word all the time", async () => {
  const { container } = render(sample);
  const word = screen.getByRole("button", { name: "unknown" });
  expect(word).toHaveAccessibleDescription("No object has it.");
  expect(screen.queryByRole("tooltip")).toBeNull();
  await userEvent.tab();
  expect(word).toHaveFocus();
  expect(screen.getByRole("tooltip")).toBeVisible();
  await expectAccessible(container);
  await userEvent.keyboard("{Escape}");
  expect(screen.queryByRole("tooltip")).toBeNull();
  expect(word).toHaveFocus();
});

test("the mouse shows it, and it stays while the mouse is over it", async () => {
  render(sample);
  await userEvent.hover(screen.getByRole("button"));
  await userEvent.hover(screen.getByRole("tooltip"));
  expect(screen.getByRole("tooltip")).toBeVisible();
  await userEvent.unhover(screen.getByRole("tooltip"));
  expect(screen.queryByRole("tooltip")).toBeNull();
});

test("one that goes somewhere is a link that the focus explains", async () => {
  render(
    <Tooltip hint="Something needs a look." to="/nodes">
      <b>With warnings</b>
    </Tooltip>,
  );
  await userEvent.tab();
  const link = screen.getByRole("link", { name: "With warnings" });
  expect(link).toHaveFocus();
  expect(link).toHaveAccessibleDescription("Something needs a look.");
  expect(screen.getByRole("tooltip")).toBeVisible();
  await userEvent.keyboard("{Enter}");
  expect(where()).toBe("/nodes");
  expect(screen.queryByRole("tooltip")).toBeNull();
});
