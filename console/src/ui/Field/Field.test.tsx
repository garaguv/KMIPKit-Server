import { expect, test } from "vitest";

import { render, screen } from "#test";

import { Field } from "./Field";

test("the label, the hint and the error are those of the control", () => {
  render(
    <Field label="Address" hint="An IP address." error="It has no port." required>
      {(control) => <input {...control} />}
    </Field>,
  );
  const input = screen.getByRole("textbox", { name: "Address" });
  expect(input).toHaveAccessibleDescription("An IP address. It has no port.");
  expect(input).toBeInvalid();
  expect(input).toBeRequired();
});

test("a hidden label is still the name", () => {
  render(
    <Field label="Theme" labelHidden>
      {(control) => <input {...control} />}
    </Field>,
  );
  const input = screen.getByRole("textbox", { name: "Theme" });
  expect(input).not.toHaveAccessibleDescription();
  expect(input).toBeValid();
});
