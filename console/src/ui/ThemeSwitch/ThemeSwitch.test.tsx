import { expect, test } from "vitest";

import { render, screen, userEvent } from "#test";

import { ThemeSwitch } from "./ThemeSwitch";

const onPage = () => document.documentElement.dataset.theme;

test("the choice is put on the page and kept, and every switch says it", async () => {
  render(
    <>
      <ThemeSwitch />
      <ThemeSwitch compact />
    </>,
  );
  expect(screen.getByRole("radio", { name: "System" })).toBeChecked();
  expect(onPage()).toBeUndefined();
  await userEvent.click(screen.getByRole("radio", { name: "Dark" }));
  expect(onPage()).toBe("dark");
  expect(localStorage.getItem("theme")).toBe("dark");
  expect(screen.getByRole("button", { name: "Change to the light theme" })).toBeInTheDocument();
  await userEvent.click(screen.getByRole("radio", { name: "System" }));
  expect(onPage()).toBeUndefined();
});

test("the button goes to the other theme, and back to that of the system", async () => {
  render(<ThemeSwitch compact />);
  await userEvent.click(screen.getByRole("button", { name: "Change to the dark theme" }));
  expect(onPage()).toBe("dark");
  await userEvent.click(screen.getByRole("button", { name: "Change to the light theme" }));
  expect(onPage()).toBeUndefined();
  expect(localStorage.getItem("theme")).toBe("system");
});
