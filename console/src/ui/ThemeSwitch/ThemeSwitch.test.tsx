import { expect, test } from "vitest";

import { render, screen, userEvent } from "#test";

import { ThemeSwitch } from "./ThemeSwitch";

const onPage = () => document.documentElement.dataset.theme;

test("the choice is put on the page and kept, and every switch says it", async () => {
  render(
    <>
      <ThemeSwitch />
      <ThemeSwitch />
    </>,
  );
  const [one, other] = screen.getAllByRole("combobox", { name: "Theme" });
  if (one === undefined || other === undefined) throw new Error("There are not two.");
  expect(one).toHaveDisplayValue("System");
  expect(onPage()).toBeUndefined();
  await userEvent.selectOptions(one, "Dark");
  expect(onPage()).toBe("dark");
  expect(other).toHaveDisplayValue("Dark");
  expect(localStorage.getItem("theme")).toBe("dark");
  await userEvent.selectOptions(other, "System");
  expect(onPage()).toBeUndefined();
});
