import { expect, test } from "vitest";

import { language } from "#i18n";
import { render, screen, userEvent } from "#test";

import { ObjectKind } from "./ObjectKind";

const secret = {
  object_type: "SecretData",
  algorithm: null,
  length: null,
  curve: null,
  certificate_type: null,
  secret_data_type: "Password",
};

test("the type in words, which one it is, and the name of KMIP for who looks for it", async () => {
  render(<ObjectKind object={secret} />);
  expect(screen.getByText("· Password")).toBeVisible();
  await userEvent.tab();
  expect(screen.getByRole("button", { name: "Secret data" })).toHaveFocus();
  expect(screen.getByRole("tooltip")).toHaveTextContent("SecretData");
});

test("in Spanish, and in a row the keyboard goes on", async () => {
  language.choose("es");
  render(<ObjectKind object={secret} passing />);
  expect(screen.getByText("Dato secreto")).toBeVisible();
  expect(screen.getByText("· Contraseña")).toBeVisible();
  await userEvent.tab();
  expect(document.body).toHaveFocus();
});
