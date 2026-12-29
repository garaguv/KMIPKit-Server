import { expect, test } from "vitest";

import { render, screen, userEvent } from "#test";

import { ThemeSwitch } from "../ThemeSwitch/ThemeSwitch";
import { LanguageSwitch } from "./LanguageSwitch";

test("the choice changes what is drawn and the language of the page, and is kept", async () => {
  render(
    <>
      <LanguageSwitch />
      <ThemeSwitch />
    </>,
  );
  expect(document.documentElement).toHaveAttribute("lang", "en");
  await userEvent.click(screen.getByRole("radio", { name: "Español" }));
  expect(screen.getByRole("group", { name: "Idioma" })).toBeInTheDocument();
  expect(screen.getByRole("radio", { name: "Sistema" })).toBeChecked();
  expect(document.documentElement).toHaveAttribute("lang", "es");
  expect(localStorage.getItem("language")).toBe("es");
});

test("the flag opens the list, on the one chosen, and the keyboard takes another", async () => {
  render(<LanguageSwitch compact />);
  await userEvent.click(screen.getByRole("button", { name: "Language: English" }));
  const now = screen.getByRole("menuitemradio", { name: "English" });
  expect(now).toBeChecked();
  expect(now).toHaveFocus();
  await userEvent.keyboard("{ArrowDown}{Enter}");
  expect(document.documentElement).toHaveAttribute("lang", "es");
  expect(screen.getByRole("button", { name: "Idioma: Español" })).toHaveFocus();
});
