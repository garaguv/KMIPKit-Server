import type { ReactNode } from "react";
import { describe, expect, test } from "vitest";

import { kmipChild, type KmipItem } from "#lib/kmip";
import { language } from "#i18n";
import {
  type Around,
  type Asked,
  certificate,
  example,
  exampleKmip,
  expectAccessible,
  fireEvent,
  refusedKmip,
  render,
  screen,
  serve,
  userEvent,
  waitFor,
  within,
} from "#test";

import {
  CreateKeyScreen,
  CreatePairScreen,
  FindScreen,
  KmipScreen,
  RegisterScreen,
  UseScreen,
} from "./index";
import { asksOf, small } from "./uses";

type Answers = Parameters<typeof serve>[0];

const all = example("describeKmip").operations.map(({ name }) => name);
const described = "GET /api/v1/kmip/description?version=3.0";
const looks: Answers = {
  "GET /api/v1/kmip": { json: { ...example("getKmip"), operations: all } },
  [described]: { json: example("describeKmip") },
  "GET /api/v1/plugin": { json: example("getPlugin") },
};
const signedIn: Around = { as: { may: ["look", "kmip"] } };

const plain = (items: readonly KmipItem[]): Record<string, unknown> =>
  Object.fromEntries(
    items.map(({ tag, value }) => [tag, Array.isArray(value) ? plain(value) : value]),
  );

/** What was asked of KMIP the last time: the operation, and its payload by its tags. */
function lastSent(asked: readonly Asked[]) {
  const item = kmipChild(
    asked.findLast(({ method }) => method === "POST")?.body as KmipItem,
    "BatchItem",
  );
  const payload = kmipChild(item, "RequestPayload")?.value;
  return {
    operation: kmipChild(item, "Operation")?.value,
    payload: plain(Array.isArray(payload) ? payload : []),
  };
}

function draw(ui: ReactNode, answers: Answers = {}, around: Around = {}) {
  const asked = serve({ ...looks, ...answers });
  return { asked, sent: () => lastSent(asked), ...render(ui, { ...signedIn, ...around }) };
}

const press = (name: string) => userEvent.click(screen.getByRole("button", { name }));
const link = (name: string) => screen.getByRole("link", { name });

describe("what is around every page of KMIP", () => {
  test("with KMIP off it says what it is and where it is turned on, and asks for nothing", async () => {
    const { container, asked } = draw(<KmipScreen />, {}, { as: { may: ["look"] } });
    expect(screen.getByText("KMIP is off in the console")).toBeInTheDocument();
    expect(screen.getByText("console.kmip: true")).toBeInTheDocument();
    expect(link("See it in the configuration")).toHaveAttribute(
      "href",
      "/configuration?setting=console.kmip",
    );
    expect(screen.queryByRole("button")).toBeNull();
    expect(asked).toEqual([]);
    await expectAccessible(container);
  });

  test("if it was turned off since, it is said in the same way", async () => {
    draw(<CreateKeyScreen />, { "GET /api/v1/kmip": { status: 403, code: "kmip_off" } });
    expect(await screen.findByText("KMIP is off in the console")).toBeInTheDocument();
  });

  test("while it comes, if it fails, and if the client may ask for nothing", async () => {
    let said: Answers[string] = { status: 503, code: "catalogue_unavailable" };
    draw(<KmipScreen />, { "GET /api/v1/kmip": () => said as { json: unknown } });
    expect(screen.getByRole("status")).toHaveTextContent("Loading what may be asked of KMIP");
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "The catalogue of the server does not answer.",
    );
    said = { json: { ...example("getKmip"), operations: [] } };
    await press("Try again");
    expect(
      await screen.findByText("This client may ask for no operation of KMIP"),
    ).toBeInTheDocument();
  });

  test("without the description of KMIP, or without what the backend makes, there is no form", async () => {
    let failed = described;
    const once = (path: string) => () =>
      failed === path ? { status: 500, code: "internal" } : (looks[path] as { json: unknown });
    const plugin = "GET /api/v1/plugin";
    draw(<CreateKeyScreen />, { [described]: once(described), [plugin]: once(plugin) });
    expect(await screen.findByText("Could not load the description of KMIP")).toBeInTheDocument();
    failed = plugin;
    await press("Try again");
    expect(await screen.findByText("Could not load what the backend can make")).toBeInTheDocument();
    expect(screen.queryByRole("textbox")).toBeNull();
    failed = "";
    await press("Try again");
    expect(await screen.findByRole("textbox", { name: "Name" })).toBeInTheDocument();
  });

  test("a form that the client may not send is not there, and it says why", async () => {
    draw(<CreateKeyScreen />, {
      "GET /api/v1/kmip": { json: { ...example("getKmip"), operations: ["Locate"] } },
    });
    expect(await screen.findByText("operators may not ask for Create")).toBeInTheDocument();
    expect(screen.queryByRole("textbox")).toBeNull();
  });

  test("the first page offers what the client may ask for, and says who asks", async () => {
    const { container } = draw(<KmipScreen />, {
      "GET /api/v1/kmip": { json: { ...example("getKmip"), operations: ["Create", "Encrypt"] } },
    });
    expect(await screen.findByRole("link", { name: "Make a symmetric key" })).toHaveAttribute(
      "href",
      "/kmip/create",
    );
    expect(link("Encrypt")).toHaveAttribute("href", "/kmip/use/Encrypt");
    expect(link("All the operations")).toHaveAttribute("href", "/kmip/operations");
    expect(screen.queryByRole("link", { name: "Make a key pair" })).toBeNull();
    expect(screen.queryByRole("link", { name: "Find objects" })).toBeNull();
    expect(screen.getByText("operators")).toBeInTheDocument();
    await expectAccessible(container);
  });
});

describe("a symmetric key", () => {
  test("is made with what is usual, and what the server answers is read", async () => {
    const { container, sent } = draw(<CreateKeyScreen />, {
      "POST /api/v1/kmip": { json: exampleKmip("Create") },
    });
    await userEvent.type(await screen.findByRole("textbox", { name: "Name" }), "payroll");
    expect(screen.getByText(/^It will be of the client operators/)).toBeInTheDocument();
    await expectAccessible(container);
    await press("Make the key");
    expect(await screen.findByRole("alert")).toHaveTextContent("The key is made");
    expect(screen.getByRole("group", { name: "The key is made" })).toHaveFocus();
    expect(sent()).toEqual({
      operation: "Create",
      payload: {
        ObjectType: "SymmetricKey",
        Attributes: {
          Name: "payroll",
          CryptographicAlgorithm: "AES",
          CryptographicLength: 256,
          CryptographicUsageMask: "Encrypt|Decrypt",
          CryptographicParameters: { BlockCipherMode: "GCM" },
        },
      },
    });
    expect(link("6f0c3a52-9d1e-4c7b-8a25-0be3f1d4c960")).toHaveAttribute(
      "href",
      "/objects/6f0c3a52-9d1e-4c7b-8a25-0be3f1d4c960",
    );
    // It is Pre-Active, as KMIP makes it, and it says where it is activated.
    expect(screen.getByText("It waits for somebody to activate it")).toBeInTheDocument();
    expect(link("Go to its page")).toHaveAttribute(
      "href",
      "/objects/6f0c3a52-9d1e-4c7b-8a25-0be3f1d4c960",
    );
    // What was written goes away with what was sent.
    expect(screen.getByRole("textbox", { name: "Name" })).toHaveValue("");
    await expectAccessible(container);
  });

  test("of another algorithm has its own length and uses, and may be used from now and stay", async () => {
    const { sent } = draw(<CreateKeyScreen />, {
      "POST /api/v1/kmip": { json: exampleKmip("Create") },
    });
    await userEvent.selectOptions(
      await screen.findByRole("combobox", { name: "Algorithm" }),
      "HMAC_SHA256",
    );
    expect(screen.queryByRole("checkbox", { name: "It encrypts with GCM" })).toBeNull();
    expect(screen.getByRole("textbox", { name: "Length" })).toHaveValue("256");
    await userEvent.click(
      screen.getByRole("checkbox", { name: "A program may take it out of the server" }),
    );
    const when = screen.getByRole("radiogroup", { name: /^When it may be used/ });
    expect(
      within(when)
        .getAllByRole("radio")
        .map((it) => (it as HTMLInputElement).labels?.[0]?.textContent),
    ).toEqual(["When somebody activates it", "From now", "From a date"]);
    expect(within(when).getByRole("radio", { name: "When somebody activates it" })).toBeChecked();
    await userEvent.click(within(when).getByRole("radio", { name: "From now" }));
    await press("Make the key");
    await screen.findByRole("alert");
    expect(screen.queryByText("It waits for somebody to activate it")).toBeNull();
    expect(sent().payload.Attributes).toEqual({
      ActivationDate: expect.stringMatching(/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/) as string,
      CryptographicAlgorithm: "HMAC_SHA256",
      CryptographicLength: 256,
      CryptographicUsageMask: "MACGenerate|MACVerify",
      Extractable: false,
    });
  });

  test("says nothing of what the server gives by itself", async () => {
    const { sent } = draw(<CreateKeyScreen />, {
      "GET /api/v1/kmip": { json: { ...example("getKmip"), defaults_are_set: true } },
      "POST /api/v1/kmip": { json: exampleKmip("Create") },
    });
    expect(await screen.findByRole("combobox", { name: "Algorithm" })).toHaveDisplayValue(
      "The one the server gives",
    );
    expect(link("Ask which they are, with Query Defaults Information")).toHaveAttribute(
      "href",
      "/kmip/operations/Query",
    );
    await userEvent.click(screen.getByRole("radio", { name: "When somebody activates it" }));
    await press("Make the key");
    await screen.findByRole("alert");
    expect(sent().payload).toEqual({ ObjectType: "SymmetricKey", Attributes: {} });
  });

  test("that KMIP refuses says why, and what was written stays", async () => {
    draw(<CreateKeyScreen />, {
      "POST /api/v1/kmip": { json: refusedKmip("refused_not_allowed") },
    });
    await userEvent.type(await screen.findByRole("textbox", { name: "Name" }), "payroll");
    await press("Make the key");
    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent("Permission Denied");
    expect(within(alert).getByText("this client may not ask for Destroy")).toHaveAttribute(
      "lang",
      "en",
    );
    expect(screen.getByRole("textbox", { name: "Name" })).toHaveValue("payroll");
  });

  test("cannot be made if the backend makes none", async () => {
    const plugin = example("getPlugin");
    draw(<CreateKeyScreen />, {
      "GET /api/v1/plugin": {
        json: { ...plugin, capabilities: { ...plugin.capabilities, supports: [] } },
      },
    });
    expect(await screen.findByText("The backend makes no keys of this kind")).toBeInTheDocument();
  });
});

test("a pair is made for what it is for, with how it is used written on both keys", async () => {
  const { container, sent } = draw(<CreatePairScreen />, {
    "POST /api/v1/kmip": { json: exampleKmip("CreateKeyPair") },
  });
  await userEvent.type(
    await screen.findByRole("textbox", { name: "Name of the private key" }),
    "invoices",
  );
  await userEvent.click(screen.getByRole("radio", { name: "To encrypt and decrypt" }));
  await expectAccessible(container);
  await press("Make the pair");
  expect(await screen.findByRole("alert")).toHaveTextContent("The two keys are made");
  expect(sent()).toEqual({
    operation: "CreateKeyPair",
    payload: {
      CommonAttributes: {
        CryptographicAlgorithm: "RSA",
        CryptographicLength: 3072,
        CryptographicParameters: {
          PaddingMethod: "OAEP",
          HashingAlgorithm: "SHA_256",
          MaskGenerator: "MGF1",
          MaskGeneratorHashingAlgorithm: "SHA_256",
        },
      },
      PrivateKeyAttributes: {
        Name: "invoices",
        CryptographicUsageMask: "Decrypt",
        Extractable: false,
      },
      PublicKeyAttributes: { CryptographicUsageMask: "Encrypt" },
    },
  });
  expect(screen.getAllByRole("link", { name: /^[0-9a-f-]{36}$/ })).toHaveLength(2);
  expect(screen.getByText("It waits for somebody to activate it")).toBeInTheDocument();
  expect(link("The private key").getAttribute("href")).toMatch(/^\/objects\/[0-9a-f-]{36}$/);
  expect(link("The public key").getAttribute("href")).toMatch(/^\/objects\/[0-9a-f-]{36}$/);

  await userEvent.selectOptions(screen.getByRole("combobox", { name: "Algorithm" }), "EC");
  expect(screen.queryByRole("radio", { name: "To encrypt and decrypt" })).toBeNull();
  await userEvent.selectOptions(screen.getByRole("combobox", { name: "Length" }), "384 bits");
  expect(screen.getByText(/HashingAlgorithm: SHA_384/)).toBeInTheDocument();
});

describe("what there is already", () => {
  const answers = { "POST /api/v1/kmip": { json: exampleKmip("Register") } };
  const choose = async (name: string) => {
    await userEvent.click(await screen.findByRole("radio", { name }));
  };

  test("a certificate comes from its PEM", async () => {
    const { container, sent } = draw(<RegisterScreen />, answers);
    fireEvent.change(await screen.findByRole("textbox", { name: "Its text, in PEM" }), {
      target: { value: certificate.pem },
    });
    await screen.findByText("SHA-256");
    await expectAccessible(container);
    await press("Register it");
    expect(await screen.findByRole("alert")).toHaveTextContent("The server has it");
    expect(sent().payload).toMatchObject({
      ObjectType: "Certificate",
      Attributes: { CryptographicUsageMask: "Verify" },
      Certificate: {
        CertificateType: "X_509",
        CertificateValue: expect.stringMatching(/^30820187/) as string,
      },
    });
    // The form begins again, with nothing of what was sent.
    expect(screen.getByRole("textbox", { name: "Its text, in PEM" })).toHaveValue("");
  });

  test("a symmetric key says its length by its bytes, and is not seen", async () => {
    const { container, sent } = draw(<RegisterScreen />, answers);
    await choose("A symmetric key");
    await userEvent.selectOptions(
      await screen.findByRole("combobox", { name: "Algorithm" }),
      "AES",
    );
    const key = "a5".repeat(16);
    const box = screen.getByLabelText(/^The bytes: Hexadecimal/);
    expect(box).toHaveAttribute("type", "password");
    await userEvent.type(box, key);
    expect(screen.getByText("It has 128 bits.")).toBeInTheDocument();
    expect(screen.queryByText(new RegExp(key))).toBeNull();
    await press("Register it");
    await screen.findByRole("alert");
    expect(sent().payload).toMatchObject({
      ObjectType: "SymmetricKey",
      Attributes: {
        CryptographicUsageMask: "Encrypt|Decrypt",
        CryptographicParameters: { BlockCipherMode: "GCM" },
      },
      SymmetricKey: {
        KeyBlock: {
          KeyFormatType: "Raw",
          KeyValue: { KeyMaterial: key },
          CryptographicAlgorithm: "AES",
          CryptographicLength: 128,
        },
      },
    });
    expect(container.innerHTML).not.toContain(key);
  });

  test("a secret is a text that is not seen", async () => {
    const { sent } = draw(<RegisterScreen />, answers);
    await choose("A secret, such as a password");
    await userEvent.type(screen.getByLabelText(/^The bytes: Text/), "ab");
    expect(screen.queryByRole("group", { name: "What it may be used for" })).toBeNull();
    await press("Register it");
    await screen.findByRole("alert");
    expect(sent().payload).toMatchObject({
      ObjectType: "SecretData",
      SecretData: {
        SecretDataType: "Password",
        KeyBlock: { KeyFormatType: "Raw", KeyValue: { KeyMaterial: "6162" } },
      },
    });
  });

  test("a key whose PEM says what it is is not asked for it, and of another it is", async () => {
    const { sent } = draw(<RegisterScreen />, answers);
    await choose("A public key");
    const write = (hexadecimal: string) => {
      const bytes = String.fromCharCode(
        ...(hexadecimal.match(/../g) ?? []).map((it) => parseInt(it, 16)),
      );
      fireEvent.change(screen.getByRole("textbox", { name: "Its text, in PEM" }), {
        target: { value: `-----BEGIN PUBLIC KEY-----\n${btoa(bytes)}\n-----END PUBLIC KEY-----` },
      });
    };
    write("3019301306072a8648ce3d020106082a8648ce3d03010703020004");
    expect(await screen.findByText("It is a key of EC, of 256 bits.")).toBeInTheDocument();
    await press("Choose another");
    // Ed25519, of which this page says nothing.
    write("300b300506032b657003020001");
    await userEvent.selectOptions(
      await screen.findByRole("combobox", { name: "Algorithm" }),
      "Ed25519",
    );
    await userEvent.type(screen.getByRole("textbox", { name: "Length" }), "256");
    await press("Register it");
    await screen.findByRole("alert");
    expect(sent().payload.PublicKey).toEqual({
      KeyBlock: {
        KeyFormatType: "X_509",
        KeyValue: { KeyMaterial: "300b300506032b657003020001" },
        CryptographicAlgorithm: "Ed25519",
        CryptographicLength: 256,
      },
    });
  });
});

describe("a search", () => {
  const found = (ids: readonly string[], count: number) => ({
    json: {
      tag: "ResponseMessage",
      value: [
        {
          tag: "BatchItem",
          value: [
            { tag: "Operation", type: "Enumeration", value: "Locate" },
            { tag: "ResultStatus", type: "Enumeration", value: "Success" },
            {
              tag: "ResponsePayload",
              value: [
                { tag: "LocatedItems", type: "Integer", value: count },
                ...ids.map((value) => ({ tag: "UniqueIdentifier", type: "Identifier", value })),
              ],
            },
          ],
        },
      ],
    },
  });

  test("asks for what is said, and each result goes to its object", async () => {
    const { container, sent } = draw(<FindScreen />, {
      "POST /api/v1/kmip": { json: exampleKmip("Locate") },
    });
    await userEvent.type(await screen.findByRole("textbox", { name: "Name" }), "payroll");
    await userEvent.selectOptions(screen.getByRole("combobox", { name: "State" }), "Destroyed");
    await userEvent.click(screen.getByText("More to look for"));
    fireEvent.change(await screen.findByLabelText("Made from"), {
      target: { value: "2026-12-01T00:00:00" },
    });
    await press("Find");
    const table = await screen.findByRole("table", { name: /^Objects of the client operators/ });
    expect(within(table).getAllByRole("link")[0]).toHaveAttribute(
      "href",
      "/objects/6f0c3a52-9d1e-4c7b-8a25-0be3f1d4c960",
    );
    expect(screen.getByText("2 in all.")).toBeInTheDocument();
    expect(link("All the objects of this client")).toHaveAttribute(
      "href",
      "/objects?owner=operators",
    );
    expect(sent()).toEqual({
      operation: "Locate",
      payload: {
        MaximumItems: 50,
        StorageStatusMask: "OnLineStorage|DestroyedStorage",
        // The date is there twice, and here is the last.
        Attributes: {
          Name: "payroll",
          State: "Destroyed",
          InitialDate: "9999-12-31T23:59:59Z",
        },
      },
    });
    await expectAccessible(container);
  });

  test("comes in pages, says why the next one did not come, and says when there is none", async () => {
    const ids = Array.from({ length: 50 }, (_, at) => `key-${at}`);
    let answer: Answers[string] = found(ids, 51);
    const { sent } = draw(<FindScreen />, {
      "POST /api/v1/kmip": () => answer as { json: unknown },
    });
    await userEvent.click(await screen.findByRole("button", { name: "Find" }));
    expect(await screen.findByText("50 shown, of 51.")).toBeInTheDocument();
    expect(screen.getByRole("group", { name: "What was found" })).toHaveFocus();
    answer = { status: 503, code: "busy" };
    await press("Show more");
    expect(await screen.findByRole("alert")).toHaveTextContent("The next ones did not come");
    answer = found(["key-50"], 51);
    await press("Show more");
    expect(await screen.findByText("51 in all.")).toBeInTheDocument();
    expect(sent().payload).toEqual({ MaximumItems: 50, OffsetItems: 50, Attributes: {} });
    answer = found([], 0);
    await press("Find");
    expect(await screen.findByText("No object is like that")).toBeInTheDocument();
    answer = { json: refusedKmip("refused_not_allowed") };
    await press("Find");
    expect(await screen.findByRole("alert")).toHaveTextContent("Permission Denied");
  });
});

describe("a key on a small text", () => {
  const key = "6f0c3a52-9d1e-4c7b-8a25-0be3f1d4c960";
  const objects = (usage: string) => `GET /api/v1/objects?owner=operators&usage=${usage}`;
  const keys = { json: example("listObjects") };
  const at = (operation: string, query = "") => ({
    ...signedIn,
    at: `/kmip/use/${operation}${query}`,
    route: "/kmip/use/:operation",
  });

  test.each(small)("%s has its form, and its answer is read", async (name) => {
    const { asks, key: of } = asksOf(name);
    const usage = of?.usage;
    const { container, sent } = draw(
      <UseScreen />,
      {
        ...(usage !== undefined && { [objects(usage)]: keys }),
        "POST /api/v1/kmip": { json: exampleKmip(name) },
      },
      at(name),
    );
    await screen.findByRole("heading", { level: 1 });
    await waitFor(() => {
      expect(container.querySelector("form")).not.toBeNull();
    });
    if (usage !== undefined) await userEvent.type(screen.getByLabelText(/^Key/), key);
    for (const tag of asks.filter((it) => it !== "DataLength")) {
      const group = screen.getByText(tag).closest("[role=group]");
      expect(group).not.toBeNull();
      await userEvent.type(within(group as HTMLElement).getByRole("textbox"), "00");
    }
    await expectAccessible(container);
    await userEvent.click(
      container.querySelector<HTMLButtonElement>("form button[type=submit]") ?? container,
    );
    expect(await screen.findByRole("alert")).toBeInTheDocument();
    const { operation, payload } = sent();
    expect(operation).toBe(name);
    expect(Object.keys(payload)).toEqual(expect.arrayContaining([...asks]));
    if (usage !== undefined) expect(payload.UniqueIdentifier).toBe(key);
    // What the key has written counts, unless another thing is said.
    if (name === "Hash")
      expect(payload.CryptographicParameters).toEqual({ HashingAlgorithm: "SHA_256" });
    else expect(payload).not.toHaveProperty("CryptographicParameters");
    await expectAccessible(container);
  });

  test("that is in the address is chosen already, and its name is said", async () => {
    const [object] = example("listObjects").items;
    if (object === undefined) throw new Error("The example has no objects.");
    draw(
      <UseScreen />,
      {
        [objects("Encrypt")]: {
          json: {
            ...example("listObjects"),
            items: [{ ...object, object_type: "SymmetricKey", names: ["payroll"] }],
          },
        },
      },
      at("Encrypt", `?object=${encodeURIComponent(object.id)}`),
    );
    const box = await screen.findByLabelText(/^Key/);
    expect(box).toHaveValue(object.id);
    await waitFor(() => {
      expect(box).toHaveAccessibleDescription("It is payroll.");
    });
  });

  test("can be written though those of the client did not come, or there is none", async () => {
    let said: Answers[string] = { status: 503, code: "catalogue_unavailable" };
    const view = () =>
      draw(<UseScreen />, { [objects("Sign")]: () => said as { json: unknown } }, at("Sign"));
    const { unmount } = view();
    const box = () => screen.findByLabelText(/^Key/);
    expect(await box()).toHaveAccessibleDescription(/^Asking which keys can do it/);
    await waitFor(async () => {
      expect(await box()).toHaveAccessibleDescription(
        /The catalogue of the server does not answer/,
      );
    });
    unmount();
    said = { json: { ...example("listObjects"), items: [] } };
    view();
    await waitFor(async () => {
      expect(await box()).toHaveAccessibleDescription(
        "No key of operators has Sign among its uses.",
      );
    });
  });

  test("reads as a text what was encrypted, and as the bytes that it is", async () => {
    const { sent } = draw(
      <UseScreen />,
      { [objects("Decrypt")]: keys, "POST /api/v1/kmip": { json: exampleKmip("Decrypt") } },
      at("Decrypt", `?object=${key}`),
    );
    const data = await screen.findByRole("group", { name: /^What was encrypted/ });
    await userEvent.type(within(data).getByRole("textbox"), "88fd");
    await userEvent.click(screen.getByText("In another way than the key says"));
    await userEvent.selectOptions(await screen.findByRole("combobox", { name: "Mode" }), "GCM");
    await press("Decrypt");
    const shown = await screen.findByRole("region", { name: "The text (Data)" });
    expect(shown).toHaveTextContent("The key works.");
    expect(sent().payload).toEqual({
      UniqueIdentifier: key,
      CryptographicParameters: { BlockCipherMode: "GCM" },
      Data: "88fd",
    });
    await userEvent.selectOptions(
      screen.getByRole("combobox", { name: "How it is written: The text (Data)" }),
      "Hexadecimal",
    );
    expect(shown).toHaveTextContent("546865206b657920776f726b732e");
  });

  test("that says that a signature is not valid is not a success", async () => {
    const answer = exampleKmip("SignatureVerify");
    const text = JSON.stringify(answer).replace('"Valid"', '"Invalid"');
    draw(
      <UseScreen />,
      { [objects("Verify")]: keys, "POST /api/v1/kmip": { json: JSON.parse(text) as unknown } },
      at("SignatureVerify", `?object=${key}`),
    );
    for (const box of await screen.findAllByRole("textbox")) await userEvent.type(box, "00");
    await press("Verify");
    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent("It is not valid");
    expect(screen.getByRole("group", { name: "It is not valid" })).toHaveFocus();
    expect(within(alert).getByRole("img", { name: "Error" })).toBeInTheDocument();
  });

  test("with a name that has no form sends to every operation", async () => {
    draw(<UseScreen />, {}, at("Sing"));
    expect(await screen.findByRole("link", { name: "All the operations" })).toBeInTheDocument();
  });
});

test("in Spanish, what the page says is in Spanish and the names of KMIP are those of the standard", async () => {
  language.choose("es");
  draw(<CreateKeyScreen />, { "POST /api/v1/kmip": { json: refusedKmip() } });
  expect(
    await screen.findByRole("heading", { level: 1, name: "Crear una clave simétrica" }),
  ).toBeInTheDocument();
  expect(await screen.findByText("CryptographicAlgorithm")).toBeInTheDocument();
  expect(screen.getByRole("checkbox", { name: "Encrypt" })).toBeChecked();
  await press("Crear la clave");
  const alert = await screen.findByRole("alert");
  expect(alert).toHaveTextContent("Permission Denied");
  // The server says it in English, and it is not translated by guess.
  expect(alert).toHaveTextContent("the console gives no secret that is not wrapped");
});

test("in Spanish, what was made says that it waits, and where it is activated", async () => {
  language.choose("es");
  draw(<CreateKeyScreen />, { "POST /api/v1/kmip": { json: exampleKmip("Create") } });
  await screen.findByRole("textbox", { name: "Nombre" });
  await press("Crear la clave");
  expect(await screen.findByText("Está a la espera de que alguien lo active")).toBeInTheDocument();
  expect(link("Ir a su página")).toHaveAttribute("href", expect.stringMatching(/^\/objects\//));
});
