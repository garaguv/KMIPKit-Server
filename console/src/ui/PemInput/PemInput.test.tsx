import { useState } from "react";
import { expect, test } from "vitest";

import { fromBase64 } from "#lib/bytes";
import { certificate, fireEvent, render, screen, userEvent } from "#test";

import { type Pem, PemInput } from "./PemInput";

const key = "-----BEGIN PRIVATE KEY-----\nAAEC\n-----END PRIVATE KEY-----\n";

function Sample({ accept }: { accept?: string[] }) {
  const [value, setValue] = useState<Pem>();
  return (
    <>
      <PemInput label="Certificate" accept={accept} value={value} onChange={setValue} />
      <output>{JSON.stringify(value)}</output>
    </>
  );
}
const box = () => screen.getByRole("textbox", { name: "Its text, in PEM" });
const paste = async (text: string) => {
  await userEvent.click(box());
  await userEvent.paste(text);
};
const open = (content: BlobPart) =>
  userEvent.upload(
    screen.getByLabelText("Open a file", { selector: "input" }),
    new File([content], "client.pem"),
  );

test("a certificate is read from its text, and it says which one it is", async () => {
  render(<Sample accept={["CERTIFICATE"]} />);
  await paste(certificate.pem);
  expect(await screen.findByText(certificate.sha256)).toBeInTheDocument();
  expect(screen.getByText(certificate.serialNumber)).toBeInTheDocument();
  expect(screen.getByRole("status")).toHaveTextContent(/^\{"kind":"CERTIFICATE","bytes":"30820187/);
  // The box is gone, and the keyboard goes on from what there is.
  expect(screen.getByRole("group", { name: "Certificate" })).toHaveFocus();
  expect(screen.getByRole("button", { name: `Copy ${certificate.sha256}` })).toBeInTheDocument();
  await userEvent.click(screen.getByRole("button", { name: "Choose another" }));
  expect(box()).toHaveValue("");
  expect(box()).toHaveFocus();
});

test("it is read from a file too, in PEM or not", async () => {
  render(<Sample accept={["CERTIFICATE"]} />);
  await open(fromBase64(certificate.pem.replace(/-----.*-----/g, "")) ?? "");
  expect(await screen.findByText(certificate.sha256)).toBeInTheDocument();
});

test("a private key where a certificate goes is refused, and is not left in sight", async () => {
  render(<Sample accept={["CERTIFICATE"]} />);
  await paste(key);
  expect(
    await screen.findByText("It is a PRIVATE KEY, and what goes here is a CERTIFICATE."),
  ).toBeInTheDocument();
  expect(box()).toHaveValue("");
  expect(screen.getByRole("status")).toBeEmptyDOMElement();
  // With the certificate beside it, that is the one taken.
  await open(key + certificate.pem);
  expect(await screen.findByText(certificate.sha256)).toBeInTheDocument();
  expect(screen.getByRole("status")).not.toHaveTextContent("PRIVATE KEY");
});

test("of a key it says what it is and how large, and never what it has", async () => {
  render(<Sample />);
  await paste(key);
  expect(await screen.findByText("3 bytes")).toBeInTheDocument();
  expect(screen.getByRole("group", { name: "Certificate" })).not.toHaveTextContent("000102");
});

test("what is no PEM is said, and a text that only says it is a certificate is not one", async () => {
  render(<Sample />);
  await paste("a text");
  expect(box()).toHaveAccessibleDescription(/There is no certificate and no key in it/);
  await open("another text");
  expect(await screen.findByRole("alert")).toHaveTextContent(/no certificate and no key/);
  await open(key.replaceAll("PRIVATE KEY", "CERTIFICATE"));
  expect(await screen.findByText("It says that it is a certificate, and it is not.")).toBeVisible();
});

test("one that is refused says one thing", async () => {
  render(
    <PemInput
      label="Key"
      required
      accept={["CERTIFICATE"]}
      value={undefined}
      onChange={() => undefined}
    />,
  );
  fireEvent.change(box(), { target: { value: key } });
  expect(await screen.findByText(/^It is a PRIVATE KEY/)).toBeInTheDocument();
  expect(screen.queryByText(/^There is no certificate/)).toBeNull();
  fireEvent.change(box(), { target: { value: "nothing" } });
  expect(screen.getByText(/^There is no certificate/)).toBeInTheDocument();
  expect(screen.queryByText(/^It is a PRIVATE KEY/)).toBeNull();
});
