import { useState } from "react";
import { expect, test } from "vitest";

import { render, screen, userEvent } from "#test";

import { TextInput } from "./TextInput";

test("what is written arrives, as a text", async () => {
  function Sample() {
    const [value, setValue] = useState("");
    return (
      <>
        <TextInput label="Name" value={value} onChange={setValue} />
        <output>{value}</output>
      </>
    );
  }
  render(<Sample />);
  await userEvent.tab();
  expect(screen.getByRole("textbox", { name: "Name" })).toHaveFocus();
  await userEvent.keyboard("ana");
  expect(screen.getByRole("status")).toHaveTextContent("ana");
});

test("a password is not seen, and a password manager knows it", () => {
  render(
    <TextInput
      label="Password"
      type="password"
      autoComplete="current-password"
      value="secret"
      onChange={() => undefined}
    />,
  );
  const input = screen.getByLabelText("Password");
  expect(input).toHaveAttribute("type", "password");
  expect(input).toHaveAttribute("autocomplete", "current-password");
});

test("with a kind it says what is wrong as it is written, and offers what is known", async () => {
  function Sample() {
    const [value, setValue] = useState("");
    return (
      <TextInput
        label="Where to"
        kind="whole-path"
        known={[{ value: "stdout" }]}
        value={value}
        onChange={setValue}
      />
    );
  }
  render(<Sample />);
  const input = screen.getByRole("combobox", { name: "Where to" });
  expect(input).toBeValid();
  await userEvent.type(input, "x");
  expect(input).toBeInvalid();
  expect(input).toHaveAccessibleDescription(/begin at the root/);
  await userEvent.clear(input);
  await userEvent.type(input, "/x");
  expect(input).toBeValid();
});
