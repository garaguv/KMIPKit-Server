import { useState } from "react";
import { expect, test } from "vitest";

import { render, screen, userEvent } from "#test";

import { TextArea, type TextAreaProps } from "./TextArea";

function Sample(props: Partial<TextAreaProps>) {
  const [value, setValue] = useState("");
  return (
    <>
      <TextArea label="Message" {...props} value={value} onChange={setValue} />
      <output>{JSON.stringify(value)}</output>
    </>
  );
}

test("Enter is another line", async () => {
  render(<Sample />);
  await userEvent.tab();
  await userEvent.keyboard("one{Enter}two");
  expect(screen.getByRole("status")).toHaveTextContent(String.raw`"one\ntwo"`);
});

test("what is not a JSON object is said, and is given as it is", async () => {
  render(<Sample json />);
  const area = screen.getByRole("textbox", { name: "Message" });
  expect(area).toBeValid();
  for (const wrong of ["{{", "[[1]", "12"]) {
    await userEvent.clear(area);
    await userEvent.type(area, wrong);
    expect(area).toHaveAccessibleDescription(/not a JSON object/);
  }
  await userEvent.clear(area);
  await userEvent.type(area, '{{"a": 1}');
  expect(area).toBeValid();
});

test("it has a measure, in bytes", async () => {
  render(<Sample maxBytes={2} />);
  await userEvent.type(screen.getByRole("textbox"), "ñn");
  expect(screen.getByRole("textbox")).toHaveAccessibleDescription(/3 bytes/);
});
