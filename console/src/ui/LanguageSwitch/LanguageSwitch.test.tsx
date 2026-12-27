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
  await userEvent.selectOptions(screen.getByRole("combobox", { name: "Language" }), "Español");
  expect(screen.getByRole("combobox", { name: "Idioma" })).toHaveDisplayValue("Español");
  expect(screen.getByRole("combobox", { name: "Tema" })).toHaveDisplayValue("Sistema");
  expect(document.documentElement).toHaveAttribute("lang", "es");
  expect(localStorage.getItem("language")).toBe("es");
});
