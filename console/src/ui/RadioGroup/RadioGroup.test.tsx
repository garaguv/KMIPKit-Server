import { useState } from "react";
import { expect, test } from "vitest";

import type { Sentence } from "#lib/sentence";
import { render, screen, userEvent } from "#test";

import { FormContext } from "../Form/findings";
import { TextInput } from "../TextInput/TextInput";
import { RadioGroup } from "./RadioGroup";

function Sample() {
  const [value, setValue] = useState<"file" | "number">();
  return (
    <RadioGroup
      label="The certificate"
      hint="By what it is known."
      required
      options={[
        { value: "file", label: "By a file", hint: "One in the disk of the server." },
        {
          value: "number",
          label: "By its number",
          children: <TextInput label="Number" value="1" onChange={() => undefined} />,
        },
      ]}
      value={value}
      onChange={setValue}
    />
  );
}

test("the arrows choose, and only what the chosen one needs is there", async () => {
  render(<Sample />);
  const group = screen.getByRole("radiogroup", { name: "The certificate" });
  expect(group).toHaveAccessibleDescription("By what it is known.");
  expect(group).toBeRequired();
  const file = screen.getByRole("radio", { name: "By a file" });
  expect(file).toHaveAccessibleDescription("One in the disk of the server.");
  expect(file).not.toBeChecked();
  await userEvent.tab();
  await userEvent.keyboard(" ");
  expect(file).toBeChecked();
  expect(screen.queryByRole("textbox")).toBeNull();
  await userEvent.keyboard("{ArrowDown}");
  expect(screen.getByRole("radio", { name: "By its number" })).toBeChecked();
  expect(screen.getByRole("group", { name: "By its number" })).toContainElement(
    screen.getByRole("textbox", { name: "Number" }),
  );
});

test("a mark is drawn before a label, and is no part of its name", () => {
  render(
    <RadioGroup
      label="The key"
      options={[{ value: "a", label: "payroll", mark: <svg aria-hidden data-testid="mark" /> }]}
      value="a"
      onChange={() => undefined}
    />,
  );
  expect(screen.getByRole("radio", { name: "payroll" })).toBeChecked();
  expect(screen.getByTestId("mark").closest("label")).toHaveTextContent("payroll");
});

test("what the server says of what the chosen one needs is said there, and not twice", () => {
  const nothing = () => undefined;
  const errors = [{ path: "certificate.number", why: "is not a number" as Sentence }];
  const options = [
    { value: "file", label: "By a file" },
    {
      value: "number",
      label: "By its number",
      children: <TextInput label="Number" path="certificate.number" value="x" onChange={nothing} />,
    },
  ];
  const draw = (value: string) => (
    <FormContext value={{ errors, forget: nothing, ask: nothing }}>
      <RadioGroup
        label="By"
        path="certificate"
        options={options}
        value={value}
        onChange={nothing}
      />
    </FormContext>
  );
  const { rerender } = render(draw("number"));
  expect(screen.getByRole("radiogroup")).toBeValid();
  expect(screen.getByRole("textbox")).toHaveAccessibleDescription("is not a number");
  rerender(draw("file"));
  expect(screen.getByRole("radiogroup")).toHaveAccessibleDescription(".number: is not a number");
});
