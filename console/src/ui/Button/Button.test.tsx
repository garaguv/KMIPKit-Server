import { expect, test, vi } from "vitest";

import { render, screen, userEvent } from "#test";

import { Button } from "./Button";

test("it is pressed with the mouse, with Enter and with the space bar", async () => {
  const onPress = vi.fn();
  render(<Button label="Refresh" onPress={onPress} />);
  await userEvent.click(screen.getByRole("button", { name: "Refresh" }));
  await userEvent.keyboard("{Enter}");
  await userEvent.keyboard(" ");
  expect(onPress).toHaveBeenCalledTimes(3);
});

test("busy, it keeps the focus and does nothing", async () => {
  const onPress = vi.fn();
  const { rerender } = render(<Button label="Save" onPress={onPress} />);
  await userEvent.tab();
  rerender(<Button label="Save" onPress={onPress} busy />);
  const button = screen.getByRole("button", { name: "Save" });
  expect(button).toHaveFocus();
  expect(button).toHaveAttribute("aria-disabled", "true");
  await userEvent.keyboard("{Enter}");
  expect(onPress).not.toHaveBeenCalled();
});

test("busy, it does not send its form", async () => {
  const onSubmit = vi.fn((event: Event) => {
    event.preventDefault();
  });
  const { container } = render(
    <form>
      <Button label="Save" submit busy />
    </form>,
  );
  container.querySelector("form")?.addEventListener("submit", onSubmit);
  await userEvent.click(screen.getByRole("button"));
  expect(onSubmit).not.toHaveBeenCalled();
});

test("disabled, the keyboard passes by", async () => {
  render(<Button label="Save" disabled />);
  await userEvent.tab();
  expect(screen.getByRole("button")).not.toHaveFocus();
});

test("what shows and hides something says which of the two", () => {
  const { rerender } = render(<Button label="More" expanded={false} />);
  expect(screen.getByRole("button", { expanded: false })).toBeInTheDocument();
  rerender(<Button label="More" expanded />);
  expect(screen.getByRole("button", { expanded: true })).toBeInTheDocument();
});
