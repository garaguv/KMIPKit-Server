import { expect, test, vi } from "vitest";

import { render, screen, userEvent } from "#test";

import { IconButton } from "./IconButton";

test("it has a name, and the keyboard presses it", async () => {
  const onPress = vi.fn();
  render(<IconButton icon="copy" label="Copy" onPress={onPress} />);
  await userEvent.tab();
  expect(screen.getByRole("button", { name: "Copy" })).toHaveFocus();
  await userEvent.keyboard("{Enter}");
  expect(onPress).toHaveBeenCalledOnce();
});
