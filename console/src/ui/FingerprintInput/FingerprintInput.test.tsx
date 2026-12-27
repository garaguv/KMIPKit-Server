import { useState } from "react";
import { expect, test } from "vitest";

import { sha256 } from "#lib/bytes";
import { certificate, render, screen, userEvent, waitFor } from "#test";

import { FingerprintInput } from "./FingerprintInput";

function Sample() {
  const [value, setValue] = useState("");
  return <FingerprintInput label="SHA-256" value={value} onChange={setValue} />;
}
const box = () => screen.getByRole("textbox", { name: "SHA-256" });
const open = (...content: BlobPart[]) =>
  userEvent.upload(
    screen.getByLabelText("Take it from a file", { selector: "input" }),
    new File(content, "file"),
  );

test("that of a certificate is of the certificate, from its file or from its text", async () => {
  render(<Sample />);
  await open(certificate.pem);
  await waitFor(() => {
    expect(box()).toHaveValue(certificate.sha256);
  });
  await userEvent.clear(box());
  await userEvent.click(box());
  await userEvent.paste(certificate.pem);
  await waitFor(() => {
    expect(box()).toHaveValue(certificate.sha256);
  });
});

test("that of any other file is of all of it", async () => {
  render(<Sample />);
  await open("a library");
  const expected = await sha256(new TextEncoder().encode("a library"));
  await waitFor(() => {
    expect(box()).toHaveValue(expected);
  });
});

test("of a file with several certificates it does not choose", async () => {
  render(<Sample />);
  await open(certificate.pem, "\n", certificate.pem);
  expect(await screen.findByRole("alert")).toHaveTextContent("It has 2, and only one goes here.");
  expect(box()).toHaveValue("");
});

test("what is written is looked at as it is written", async () => {
  render(<Sample />);
  await userEvent.type(box(), "5f:2a");
  expect(box()).toHaveAccessibleDescription(/4 digits/);
});
