import { useState } from "react";
import { expect, test } from "vitest";

import { render, screen, userEvent } from "#test";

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
