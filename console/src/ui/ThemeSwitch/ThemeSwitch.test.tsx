import { beforeEach, expect, test, vi } from "vitest";

import { render, screen, userEvent } from "#test";

import { applyTheme, storedTheme } from "./theme";
import { ThemeSwitch } from "./ThemeSwitch";

const onPage = () => document.documentElement.dataset.theme;

beforeEach(() => {
  localStorage.clear();
  applyTheme("system");
});

test("the choice is put on the page and kept, and nothing else is", async () => {
  render(<ThemeSwitch />);
  const select = screen.getByRole("combobox", { name: "Theme" });
  expect(select).toHaveDisplayValue("System");
  expect(onPage()).toBeUndefined();
  await userEvent.selectOptions(select, "Dark");
  expect(onPage()).toBe("dark");
  expect(Object.entries(localStorage)).toEqual([["theme", "dark"]]);
  await userEvent.selectOptions(select, "System");
  expect(onPage()).toBeUndefined();
});

test("what is kept is used the next time, if it is a theme", () => {
  localStorage.setItem("theme", "light");
  expect(storedTheme()).toBe("light");
  localStorage.setItem("theme", "red");
  expect(storedTheme()).toBe("system");
});

test("a browser that keeps nothing still changes", async () => {
  vi.spyOn(Storage.prototype, "getItem").mockImplementation(() => {
    throw new Error("denied");
  });
  vi.spyOn(Storage.prototype, "setItem").mockImplementation(() => {
    throw new Error("denied");
  });
  render(<ThemeSwitch />);
  await userEvent.selectOptions(screen.getByRole("combobox"), "Dark");
  expect(onPage()).toBe("dark");
});
