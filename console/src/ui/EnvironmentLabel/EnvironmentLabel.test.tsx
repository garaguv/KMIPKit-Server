import { expect, test } from "vitest";

import { expectAccessible, render, screen, userEvent } from "#test";

import { EnvironmentLabel } from "./EnvironmentLabel";

test("it says what the server is for, and opens the rest with the keyboard", async () => {
  const { container } = render(
    <EnvironmentLabel label="Not for production" tone="warning" title="Notices">
      <p>It has had no audit.</p>
    </EnvironmentLabel>,
  );
  expect(screen.queryByText("It has had no audit.")).toBeNull();
  await userEvent.tab();
  const label = screen.getByRole("button", { name: "Not for production" });
  expect(label).toHaveFocus();
  await userEvent.keyboard("{Enter}");
  expect(screen.getByRole("dialog", { name: "Notices" })).toHaveTextContent("It has had no audit.");
  await expectAccessible(container);
  await userEvent.keyboard("{Escape}");
  expect(screen.queryByRole("dialog")).toBeNull();
  expect(label).toHaveFocus();
});
