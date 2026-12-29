import { expect, test, vi } from "vitest";

import { expectAccessible, fireEvent, render, screen, userEvent } from "#test";

import { Button } from "../Button/Button";
import { Menu } from "./Menu";

function draw() {
  const onPress = vi.fn();
  const given = render(
    <>
      <Menu
        label="Actions"
        items={["Activate", "Revoke", "Destroy"].map((label) => ({
          label,
          onPress: () => {
            onPress(label);
          },
        }))}
      />
      <Button label="After" />
    </>,
  );
  return { onPress, ...given };
}
const item = (name: string) => screen.getByRole("menuitem", { name });

test("the keyboard opens it, goes round it and chooses, and the focus comes back", async () => {
  const { onPress, container } = draw();
  expect(screen.queryByRole("menu")).toBeNull();
  await userEvent.tab();
  await userEvent.keyboard("{Enter}");
  expect(screen.getByRole("menu", { name: "Actions" })).toBeVisible();
  expect(item("Activate")).toHaveFocus();
  await expectAccessible(container);
  await userEvent.keyboard("{ArrowUp}");
  expect(item("Destroy")).toHaveFocus();
  await userEvent.keyboard("{ArrowDown}{ArrowDown}");
  expect(item("Revoke")).toHaveFocus();
  await userEvent.keyboard("{End}{Home}{ArrowDown}{Enter}");
  expect(onPress).toHaveBeenCalledExactlyOnceWith("Revoke");
  expect(screen.queryByRole("menu")).toBeNull();
  expect(screen.getByRole("button", { name: "Actions" })).toHaveFocus();
});

test("Escape closes it, and Tab goes on after the button", async () => {
  const { onPress } = draw();
  const button = screen.getByRole("button", { name: "Actions" });
  await userEvent.click(button);
  await userEvent.keyboard("{Escape}");
  expect(screen.queryByRole("menu")).toBeNull();
  expect(button).toHaveFocus();
  await userEvent.keyboard("{Enter}{Tab}");
  expect(screen.queryByRole("menu")).toBeNull();
  expect(screen.getByRole("button", { name: "After" })).toHaveFocus();
  expect(onPress).not.toHaveBeenCalled();
});

test("a press outside closes it, and so does the page when it moves", async () => {
  draw();
  const button = screen.getByRole("button", { name: "Actions" });
  await userEvent.click(button);
  await userEvent.click(document.body);
  expect(screen.queryByRole("menu")).toBeNull();
  await userEvent.click(button);
  expect(screen.getByRole("menu")).toBeVisible();
  fireEvent.scroll(document);
  expect(screen.queryByRole("menu")).toBeNull();
});

test("what cannot be done says why, the keyboard reaches it, and pressing it does nothing", async () => {
  const why = "An active object is not destroyed.";
  render(<Menu label="Actions" items={[{ label: "Destroy", why }]} />);
  await userEvent.click(screen.getByRole("button", { name: "Actions" }));
  expect(item("Destroy")).toHaveFocus();
  expect(item("Destroy")).toHaveAccessibleDescription(why);
  expect(item("Destroy")).toHaveAttribute("aria-disabled", "true");
  await userEvent.keyboard("{Enter}");
  expect(screen.getByRole("menu")).toBeVisible();
});

test("those that go together are under one title, and what has to be known is read with it", async () => {
  const onPress = vi.fn();
  const hint = "Only for some clients.";
  const { container } = render(
    <Menu
      label="Actions"
      items={[
        { label: "Decrypt", group: "Use it", hint, onPress },
        { label: "Verify", group: "Use it", onPress },
        { label: "Destroy", group: "Change it", onPress },
      ]}
    />,
  );
  await userEvent.click(screen.getByRole("button", { name: "Actions" }));
  expect(screen.getAllByText("Use it")).toHaveLength(1);
  expect(screen.getByText("Change it")).toBeVisible();
  expect(item("Decrypt")).toHaveAccessibleDescription(hint);
  await expectAccessible(container);
  await userEvent.keyboard("{Enter}");
  expect(onPress).toHaveBeenCalledOnce();
});
