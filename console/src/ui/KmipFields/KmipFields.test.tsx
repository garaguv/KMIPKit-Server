import { useState } from "react";
import { describe, expect, test } from "vitest";

import { language } from "#i18n";
import type { KmipField, KmipValues } from "#lib/kmip";
import {
  certificate,
  example,
  expectAccessible,
  fireEvent,
  misfitsOfKmip,
  render,
  screen,
  userEvent,
  waitFor,
  within,
} from "#test";

import { Form } from "../Form/Form";
import { KmipFields } from "./KmipFields";

const kmip = example("describeKmip");
const requestOf = (name: string) => kmip.operations.find((it) => it.name === name)?.request ?? [];
const field = (type: string, more: Partial<KmipField> = {}, of: string | null = null) => ({
  tag: "It",
  values: [{ type, of }],
  ...more,
});

/** Draws some fields, and gives what they have given the last time. */
function draw(fields: readonly KmipField[], start: KmipValues = {}, of = "It.request") {
  const seen = { value: start };
  function Sample() {
    const [value, setValue] = useState(start);
    seen.value = value;
    return (
      <Form submitLabel="Send" onSubmit={() => undefined}>
        <KmipFields kmip={kmip} fields={fields} of={of} value={value} onChange={setValue} />
      </Form>
    );
  }
  const view = render(<Sample />);
  return { ...view, given: () => seen.value };
}

const type = (box: HTMLElement, text: string) => userEvent.type(box, text);
const choose = (name: string, option: string) =>
  userEvent.selectOptions(screen.getByRole("combobox", { name }), option);

/** Opens every part, and the parts inside of them. */
async function openAll(container: Element) {
  const closed = () => container.querySelectorAll<HTMLDetailsElement>("details:not([open])");
  while (closed().length > 0) {
    for (const part of closed()) {
      part.open = true;
      // jsdom says it later, and one after another.
      fireEvent(part, new Event("toggle"));
    }
    await waitFor(() => {
      expect(container.querySelector("details[open] > summary:last-child")).toBeNull();
    });
  }
}

describe("each kind of value has its control, and gives what goes in the message", () => {
  test("a text, an identifier and a number", async () => {
    const { given } = draw([
      { ...field("TextString"), tag: "LogMessage" },
      { ...field("Integer"), tag: "DataLength" },
      { ...field("Interval"), tag: "LeaseTime" },
    ]);
    await type(screen.getByRole("textbox", { name: "LogMessage" }), "hi");
    await type(screen.getByRole("textbox", { name: "DataLength" }), "32");
    await type(screen.getByRole("textbox", { name: "LeaseTime" }), "2");
    await choose("Unit of: LeaseTime", "minutes");
    expect(given()).toEqual({ LogMessage: "hi", DataLength: 32, LeaseTime: 120 });
    await userEvent.clear(screen.getByRole("textbox", { name: "LogMessage" }));
    expect(given()).toEqual({ DataLength: 32, LeaseTime: 120 });
  });

  test("an enumeration, one with no names, and a yes or no that may be left out", async () => {
    const { given } = draw([
      { ...field("Enumeration", {}, "State"), tag: "State" },
      { ...field("Enumeration"), tag: "OpaqueDataType" },
      { ...field("Boolean"), tag: "Fresh" },
    ]);
    await choose("State", "Active");
    await choose("Fresh", "No");
    const number = screen.getByRole("textbox", { name: "OpaqueDataType" });
    await type(number, "0x8000");
    expect(number).toBeInvalid();
    await type(number, "0001");
    expect(number).toBeValid();
    expect(given()).toEqual({ State: "Active", OpaqueDataType: "0x80000001", Fresh: false });
    await choose("Fresh", "Left out");
    expect(given()).not.toHaveProperty("Fresh");
  });

  test("a mask is the list of its names", async () => {
    const { given } = draw([field("Integer", {}, "CryptographicUsageMask")]);
    await userEvent.click(screen.getByRole("checkbox", { name: "Encrypt" }));
    await userEvent.click(screen.getByRole("checkbox", { name: "Decrypt" }));
    expect(given()).toEqual({ It: ["Encrypt", "Decrypt"] });
    await userEvent.click(screen.getByRole("checkbox", { name: "Encrypt" }));
    await userEvent.click(screen.getByRole("checkbox", { name: "Decrypt" }));
    expect(given()).toEqual({});
  });

  test("a date", () => {
    const { given } = draw([field("DateTime")]);
    fireEvent.change(screen.getByLabelText("It"), { target: { value: "2026-12-27T18:20:33" } });
    expect(given()).toEqual({ It: expect.stringMatching(/^2026-12-2\dT\d\d:20:33Z$/) as string });
  });

  test("bytes are hexadecimal, and a large number keeps the zeros of who writes it on the screen alone", async () => {
    const { given } = draw([
      { ...field("ByteString"), tag: "IVCounterNonce" },
      { ...field("BigInteger"), tag: "Modulus" },
    ]);
    const boxOf = (name: string) =>
      within(screen.getByRole("group", { name })).getByRole("textbox");
    const number = boxOf("Modulus");
    await type(boxOf("IVCounterNonce"), "00ff");
    await type(number, "00ff");
    expect(number).toHaveValue("00ff");
    expect(given()).toEqual({ IVCounterNonce: "00ff", Modulus: 255n });
  });

  test("one of several types says its own when it would be taken for another", async () => {
    const { given } = draw([
      {
        tag: "UniqueIdentifier",
        values: [
          { type: "Identifier", of: null },
          { type: "NameReference", of: null },
          { type: "Integer", of: null },
        ],
      },
    ]);
    const box = () => screen.getByRole("textbox", { name: "UniqueIdentifier" });
    await type(box(), "a1");
    expect(given()).toEqual({ UniqueIdentifier: "a1" });
    await choose("Given as", "NameReference");
    expect(given()).toEqual({});
    await type(box(), "payroll");
    expect(given()).toEqual({ UniqueIdentifier: { type: "NameReference", value: "payroll" } });
    // It is still a name when it is emptied.
    await userEvent.clear(box());
    expect(screen.getByRole("combobox", { name: "Given as" })).toHaveDisplayValue("NameReference");
    await choose("Given as", "Integer");
    await type(box(), "-1");
    expect(given()).toEqual({ UniqueIdentifier: -1 });
  });
});

test("what may be of several types has its name over the box, and not only for a screen reader", async () => {
  const { container } = render(
    <KmipFields
      kmip={kmip}
      of="Encrypt.request"
      fields={requestOf("Encrypt").filter(({ tag }) => tag === "UniqueIdentifier")}
      value={{}}
      onChange={() => undefined}
    />,
  );
  const [label] =
    screen.getByRole<HTMLInputElement>("textbox", { name: "UniqueIdentifier" }).labels ?? [];
  expect(label?.className).not.toMatch(/hidden/);
  await expectAccessible(container);
});

test("a structure that may be left out is not there until something is written in it, and then it is asked for whole", async () => {
  const { given } = draw(requestOf("Revoke").filter(({ tag }) => tag === "RevocationReason"));
  await userEvent.click(screen.getByText("RevocationReason"));
  const code = await screen.findByRole("combobox", { name: "RevocationReasonCode" });
  const message = screen.getByRole("textbox", { name: "RevocationMessage" });
  expect(code).not.toBeRequired();
  await type(message, "x");
  expect(code).toBeRequired();
  await userEvent.selectOptions(code, "KeyCompromise");
  expect(given()).toEqual({
    RevocationReason: { RevocationReasonCode: "KeyCompromise", RevocationMessage: "x" },
  });
  await userEvent.clear(message);
  await userEvent.selectOptions(code, "Choose one");
  expect(given()).toEqual({});
  // It is still open: whoever emptied it may go on.
  expect(message).toBeVisible();
});

test("attributes are chosen among those that are left, and one that may be several times is", async () => {
  const { given } = draw(requestOf("Locate").filter(({ tag }) => tag === "Attributes"));
  const add = screen.getByRole("button", { name: "Add an attribute" });
  const which = () => screen.getByRole("combobox", { name: "Add an attribute" });
  await userEvent.selectOptions(which(), "Name");
  await userEvent.click(add);
  await type(screen.getByRole("textbox", { name: "Name" }), "a");
  await userEvent.selectOptions(which(), "Comment");
  await userEvent.click(add);
  // It has nothing yet: it is there to be filled, and is not given.
  expect(given()).toEqual({ Attributes: { Name: ["a"] } });
  expect(screen.getByRole("textbox", { name: "Comment" })).toBeRequired();
  expect(within(which()).queryByRole("option", { name: "Comment" })).toBeNull();
  await userEvent.selectOptions(which(), "Name");
  await userEvent.click(add);
  await type(screen.getByRole("textbox", { name: "Name, 2" }), "b");
  await type(screen.getByRole("textbox", { name: "Comment" }), "c");
  expect(given()).toEqual({ Attributes: { Name: ["a", "b"], Comment: "c" } });
  await userEvent.click(screen.getByRole("button", { name: "Remove: Name" }));
  expect(given()).toEqual({ Attributes: { Name: ["b"], Comment: "c" } });
  expect(screen.getByRole("textbox", { name: "Name" })).toHaveValue("b");
});

test("one attribute is chosen by its name, and one that is given with no value is there to be filled", async () => {
  const fields = requestOf("SetAttribute").filter(({ tag }) => tag === "NewAttribute");
  const { given } = draw(fields, { NewAttribute: { Comment: undefined } });
  await type(screen.getByRole("textbox", { name: "Comment" }), "x");
  expect(given()).toEqual({ NewAttribute: { Comment: "x" } });
  await choose("Which attribute", "Sensitive");
  expect(given()).toEqual({});
  await choose("Sensitive", "Yes");
  expect(given()).toEqual({ NewAttribute: { Sensitive: true } });
});

test("what may be several times is a list, of values or of structures", async () => {
  const { given } = draw([
    ...requestOf("Query").filter(({ tag }) => tag === "QueryFunction"),
    ...requestOf("DiscoverVersions"),
    ...requestOf("GetAttributes").filter(({ tag }) => tag === "AttributeReference"),
  ]);
  await userEvent.click(screen.getByRole("checkbox", { name: "QueryProfiles" }));
  await userEvent.click(screen.getByRole("button", { name: "Add: ProtocolVersion" }));
  await type(screen.getByRole("textbox", { name: "ProtocolVersionMajor" }), "3");
  await type(screen.getByRole("textbox", { name: "ProtocolVersionMinor" }), "0");
  await userEvent.click(screen.getByRole("button", { name: "Add: AttributeReference" }));
  await choose("AttributeReference, 1", "State");
  expect(given()).toEqual({
    QueryFunction: ["QueryProfiles"],
    ProtocolVersion: [{ ProtocolVersionMajor: 3, ProtocolVersionMinor: 0 }],
    AttributeReference: ["State"],
  });
  await userEvent.click(screen.getByRole("button", { name: "Remove: ProtocolVersion" }));
  await userEvent.click(
    within(await screen.findByRole("dialog")).getByRole("button", {
      name: "Remove: ProtocolVersion",
    }),
  );
  await waitFor(() => {
    expect(given()).not.toHaveProperty("ProtocolVersion");
  });
});

test("an object is that of its type, and a PEM fills it", async () => {
  const { given } = draw(requestOf("Register"));
  expect(screen.getByText(/^What goes here depends on the ObjectType/)).toBeInTheDocument();
  await choose("ObjectType", "Certificate");
  fireEvent.change(screen.getByRole("textbox", { name: "Its text, in PEM" }), {
    target: { value: certificate.pem },
  });
  await waitFor(() => {
    expect(given()).toMatchObject({ Certificate: { CertificateType: "X_509" } });
  });
  expect(screen.getByRole("combobox", { name: "CertificateType" })).toHaveDisplayValue("X_509");
  // What is changed by hand is not that PEM any more, and nothing of it is kept.
  expect(screen.getByText(certificate.sha256)).toBeInTheDocument();
  await userEvent.selectOptions(screen.getByRole("combobox", { name: "CertificateType" }), "PGP");
  expect(screen.queryByText(certificate.sha256)).toBeNull();
  expect(given()).toMatchObject({ Certificate: { CertificateType: "PGP" } });
  // What was written of a certificate does not go with a key.
  await choose("ObjectType", "SymmetricKey");
  expect(given()).toEqual({ ObjectType: "SymmetricKey" });
  expect(screen.queryByText("Its text, in PEM")).toBeNull();
});

test("a secret is not seen, neither while it is typed nor after", async () => {
  const { container, given } = draw([
    { ...field("ByteString", { secret: true }), tag: "KeyMaterial" },
    { ...field("TextString", { secret: true }), tag: "Password" },
    { ...field("BigInteger", { secret: true }), tag: "D" },
  ]);
  const boxes = Array.from(container.querySelectorAll("input"));
  expect(boxes).toHaveLength(3);
  for (const box of boxes) {
    expect(box).toHaveAttribute("type", "password");
    expect(box).toHaveAttribute("autocomplete", "new-password");
    await type(box, "a5a5a5");
  }
  expect(given()).toEqual({ KeyMaterial: "a5a5a5", Password: "a5a5a5", D: 0xa5a5a5n });
  await userEvent.tab();
  expect(container.innerHTML.replace(/ value="[^"]*"/g, "")).not.toContain("a5a5a5");
  expect(screen.queryByText(/a5a5a5/)).toBeNull();
});

test.each(kmip.operations.map(({ name, request }) => [name, request] as const))(
  "%s is drawn whole",
  async (name, request) => {
    for (const objectType of request.some(({ tag }) => tag === null)
      ? kmip.objects.map((it) => it.object_type)
      : [undefined]) {
      const { container, given, unmount } = draw(
        request,
        objectType === undefined ? {} : { ObjectType: objectType },
      );
      await openAll(container);
      const names = Array.from(
        container.querySelectorAll("label, summary, [role=group] > div > span"),
      )
        .map((it) => it.textContent)
        .join("\n");
      for (const { tag } of request) if (tag !== null) expect(names).toContain(tag);
      // Drawn and opened, it gives nothing: what goes is what somebody writes.
      expect(given()).toEqual(objectType === undefined ? {} : { ObjectType: objectType });
      // Nothing of it is wrong: what it lacks, whoever writes has to say.
      expect(misfitsOfKmip(name, given()).filter((it) => !it.includes("required"))).toEqual(
        // One object among those that there are, or none.
        objectType === undefined ? [] : [" must match exactly one schema in oneOf"],
      );
      unmount();
    }
  },
);

test("a field has its help in the language of the page, and none if it has only its name", async () => {
  language.choose("es");
  const { container } = draw(requestOf("Revoke"), { RevocationReason: {} }, "Revoke.request");
  await openAll(container);
  expect(screen.getByRole("group", { name: "UniqueIdentifier" })).toHaveAccessibleDescription(
    "El identificador del objeto que se revoca.",
  );
  expect(screen.getByText(/^Cuándo se comprometió la clave/)).toBeInTheDocument();
  expect(screen.getByText("RevocationMessage")).toBeInTheDocument();
  expect(container).not.toHaveTextContent(/Revocation Message\.|Unix|ID Placeholder/);
});
