import { useState } from "react";
import { expect, test } from "vitest";

import { render, screen, userEvent } from "#test";

import { BytesInput, type BytesInputProps } from "./BytesInput";

function Sample({ start, ...props }: Partial<BytesInputProps> & { start?: string }) {
  const [value, setValue] = useState(start);
  return (
    <>
      <BytesInput label="Data" {...props} value={value} onChange={setValue} />
      <output>{value ?? "none"}</output>
    </>
  );
}
const said = () => screen.getByRole("status").textContent;
const form = () => screen.getByRole("combobox", { name: "Written as" });

test("a text is given as the hexadecimal of its UTF-8", async () => {
  render(<Sample />);
  const box = screen.getByRole("textbox", { name: "The bytes: Text" });
  await userEvent.type(box, "añ");
  expect(said()).toBe("61c3b1");
  expect(screen.getByRole("group", { name: "Data" })).toHaveTextContent("3 bytes");
  await userEvent.clear(box);
  expect(said()).toBe("none");
});

test("what is written means another thing when it is written as another", async () => {
  render(<Sample />);
  await userEvent.type(screen.getByRole("textbox"), "00ff");
  expect(said()).toBe("30306666");
  await userEvent.selectOptions(form(), "Hexadecimal");
  expect(said()).toBe("00ff");
  await userEvent.selectOptions(form(), "Base64");
  expect(said()).toBe("d347df");
  expect(screen.getByRole("textbox")).toHaveValue("00ff");
});

test("what is wrong is said and is not given", async () => {
  render(<Sample start="0a" />);
  expect(form()).toHaveDisplayValue("Hexadecimal");
  await userEvent.type(screen.getByRole("textbox"), "0");
  expect(screen.getByRole("textbox")).toHaveAccessibleDescription(/two for each byte/);
  expect(said()).toBe("0a");
});

test("a secret is not seen", async () => {
  render(<Sample secret />);
  const box = screen.getByLabelText("The bytes: Text");
  expect(box).toHaveAttribute("type", "password");
  await userEvent.type(box, "a");
  expect(said()).toBe("61");
});

test("what was there is a text where one is expected, and hexadecimal if it is none or another form is", () => {
  const { unmount } = render(<Sample start="61c3b1" />);
  expect(screen.getByRole("textbox", { name: "The bytes: Text" })).toHaveValue("añ");
  unmount();
  render(<Sample start="61c3b1" form="hexadecimal" />);
  expect(screen.getByRole("textbox", { name: "The bytes: Hexadecimal" })).toHaveValue("61c3b1");
});
