import { expect, test } from "vitest";

import type { Sentence } from "#lib/sentence";
import { render, screen } from "#test";

import { type Finding, FormContext } from "../Form/findings";
import { Field } from "./Field";
import { FieldGroup } from "./FieldGroup";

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

const why = (text: string) => text as Sentence;
const found = (...errors: Finding[]) => ({
  errors,
  forget: () => undefined,
  ask: () => undefined,
});

test("what the server says of its place, or of something inside of it, is under the control and stops nothing", () => {
  render(
    <FormContext
      value={found(
        { path: "clients[1].name", why: why("is missing") },
        { path: "clients[1].name[3]", why: why("is twice") },
        { path: "clients[1].name_of_another", why: why("is another setting") },
        { path: null, why: why("is of the whole") },
      )}
    >
      <Field label="Name" path="clients[1].name">
        {(control) => <input {...control} />}
      </Field>
    </FormContext>,
  );
  const input = screen.getByRole<HTMLInputElement>("textbox", { name: "Name" });
  expect(input).toHaveAccessibleDescription("is missing [3]: is twice");
  expect(input).toHaveAttribute("aria-invalid", "true");
  expect(input.validity.valid).toBe(true);
  expect(screen.getByText("is missing")).toHaveAttribute("lang", "en");
});

test("the browser does not send what is wrong nor what is not finished, and only the first is seen", () => {
  const { rerender } = render(
    <Field label="Name" unfinished="Press the button first.">
      {(control) => <input {...control} />}
    </Field>,
  );
  const input = screen.getByRole<HTMLInputElement>("textbox", { name: "Name" });
  expect(input.validationMessage).toBe("Press the button first.");
  expect(input).not.toHaveAccessibleDescription();
  rerender(
    <Field label="Name" error="It is too long.">
      {(control) => <input {...control} />}
    </Field>,
  );
  expect(input.validationMessage).toBe("It is too long.");
  rerender(<Field label="Name">{(control) => <input {...control} />}</Field>);
  expect(input.validity.valid).toBe(true);
});

test("a group has the name, the hint and the error of the whole", () => {
  render(
    <FieldGroup label="Operations" hint="What it may ask." error="There is none." actions="All">
      <input aria-label="Get" />
    </FieldGroup>,
  );
  const group = screen.getByRole("group", { name: "Operations" });
  expect(group).toHaveAccessibleDescription("What it may ask. There is none.");
  expect(group).toHaveTextContent("All");
});
