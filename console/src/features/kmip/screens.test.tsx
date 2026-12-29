import type { ReactNode } from "react";
import { describe, expect, test, vi } from "vitest";

import { kmipChild, type KmipItem } from "#lib/kmip";
import { language } from "#i18n";
import {
  type Around,
  type Asked,
  certificate,
  cleanup,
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
  where,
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

/** What `sendKmip` answers when KMIP refuses something with a message. */
const refusedFor = (why: string) =>
  JSON.parse(
    JSON.stringify(refusedKmip()).replace(
      /("tag":"ResultMessage","type":"TextString","value":")[^"]*/,
      `$1${why}`,
    ),
  ) as unknown;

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
    expect(screen.queryByText("On a small text, to see that a key works.")).toBeNull();
    expect(screen.getByText(/^Asked for as the client operators\./)).toBeInTheDocument();
    expect(screen.getByText("2 operations that this client may ask for")).toBeInTheDocument();
    await expectAccessible(container);
  });
});

test("each form says in the first page what it does, and each group what it is", async () => {
  draw(<KmipScreen />);
  await screen.findByRole("link", { name: "Make a key pair" });
  for (const said of [
    "A new object, of this client.",
    "A certificate, a key or a secret that was made in another place.",
    "On a small text, to see that a key works.",
    "Reads what a key encrypted.",
    "Whether a code is that of a text, with the key that made it.",
    "Asked of the server itself. No object is used.",
    "The hash of a small text. No key is used.",
  ])
    expect(screen.getByText(said)).toBeInTheDocument();
});

describe("a symmetric key", () => {
  test("is made with what is usual, and what the server answers is read", async () => {
    const { container, sent } = draw(<CreateKeyScreen />, {
      "POST /api/v1/kmip": { json: exampleKmip("Create") },
    });
    await userEvent.type(await screen.findByRole("textbox", { name: "Name" }), "payroll");
    expect(screen.getByText(/^It will be of the client operators/)).toBeInTheDocument();
    expect(screen.getByText("A 256-bit AES key, to encrypt and decrypt.")).toBeInTheDocument();
    expect(screen.getByText("It will wait until somebody activates it.")).toBeInTheDocument();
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
    // It is Pre-Active, as KMIP makes it, and what comes next is there.
    expect(screen.getByRole("heading", { name: "payroll" })).toBeInTheDocument();
    expect(screen.getByText("Not active yet")).toBeInTheDocument();
    expect(link("Open it")).toHaveAttribute(
      "href",
      "/objects/6f0c3a52-9d1e-4c7b-8a25-0be3f1d4c960",
    );
    await expectAccessible(container);
    // What was written goes away with what was sent.
    expect(screen.queryByRole("textbox")).toBeNull();
    await press("Make another");
    expect(screen.getByRole("group", { name: "What will be made" })).toHaveFocus();
    expect(screen.getByRole("textbox", { name: "Name" })).toHaveValue("");
    await expectAccessible(container);
  });

  test("is activated where it was made, and then it can be tried", async () => {
    let said: Answers[string] = { json: exampleKmip("Create") };
    const { container, sent } = draw(<CreateKeyScreen />, {
      "POST /api/v1/kmip": () => said as { json: unknown },
    });
    await screen.findByRole("textbox", { name: "Name" });
    await press("Make the key");
    said = { json: refusedKmip("refused_not_allowed") };
    await userEvent.click(await screen.findByRole("button", { name: "Activate it" }));
    expect(await screen.findByText("KMIP refused it: Activate was not done")).toBeInTheDocument();
    expect(screen.getByText("Not active yet")).toBeInTheDocument();
    said = { json: exampleKmip("Activate") };
    await press("Activate it");
    expect(await screen.findByText("It was activated")).toBeInTheDocument();
    expect(sent()).toEqual({
      operation: "Activate",
      payload: { UniqueIdentifier: "6f0c3a52-9d1e-4c7b-8a25-0be3f1d4c960" },
    });
    expect(screen.getByText("Active")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Activate it" })).toBeNull();
    expect(link("Try it: Encrypt")).toHaveAttribute(
      "href",
      "/kmip/use/Encrypt?object=6f0c3a52-9d1e-4c7b-8a25-0be3f1d4c960",
    );
    await expectAccessible(container);
  });

  test("while nobody answers it waits, and with no answer it is not said that nothing was done", async () => {
    let lose: (why: Error) => void = () => undefined;
    draw(<CreateKeyScreen />, {
      "POST /api/v1/kmip": () =>
        new Promise((_, reject) => {
          lose = reject;
        }),
    });
    await userEvent.type(await screen.findByRole("textbox", { name: "Name" }), "payroll");
    await press("Make the key");
    expect(await screen.findByText("Waiting for the answer of the server")).toBeInTheDocument();
    lose(new TypeError("the connection was lost"));
    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent("it is not known whether it was done");
    expect(within(alert).getByRole("img", { name: "Warning" })).toBeInTheDocument();
    expect(link("See the objects of operators")).toHaveAttribute(
      "href",
      "/objects?owner=operators",
    );
    expect(screen.queryByText("Waiting for the answer of the server")).toBeNull();
    expect(screen.getByRole("textbox", { name: "Name" })).toHaveValue("payroll");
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
    expect(screen.getByRole("combobox", { name: "Length" })).toHaveValue("256");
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
    expect(
      screen.getByText(
        "A 256-bit HMAC_SHA256 key, to make authentication codes and verify authentication codes.",
      ),
    ).toBeInTheDocument();
    expect(screen.getByText("It can be used from now.")).toBeInTheDocument();
    expect(screen.getByText("The server will give it to nobody.")).toBeInTheDocument();
    await press("Make the key");
    await screen.findByRole("alert");
    // The clock of the server says whether it is active already, and nobody asked it.
    expect(screen.getByText("It begins to be used:")).toBeInTheDocument();
    expect(screen.queryByText("Not active yet")).toBeNull();
    expect(screen.queryByRole("button", { name: "Activate it" })).toBeNull();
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
    expect(screen.getByText(/^A symmetric key\. The server gives what is not said/)).toBeVisible();
    await userEvent.click(screen.getByRole("radio", { name: "When somebody activates it" }));
    await press("Make the key");
    await screen.findByRole("alert");
    expect(sent().payload).toEqual({ ObjectType: "SymmetricKey", Attributes: {} });
  });

  test("without GCM has another mode written on it, to encrypt at once", async () => {
    const { sent } = draw(<CreateKeyScreen />, {
      "POST /api/v1/kmip": { json: exampleKmip("Create") },
    });
    await userEvent.click(await screen.findByRole("checkbox", { name: "It encrypts with GCM" }));
    expect(screen.getByRole("combobox", { name: "How it encrypts" })).toHaveValue("CBC");
    await userEvent.selectOptions(screen.getByRole("combobox", { name: "Algorithm" }), "DES3");
    expect(screen.queryByRole("checkbox", { name: "It encrypts with GCM" })).toBeNull();
    expect(screen.getByRole("combobox", { name: "How it encrypts" })).toHaveValue("CBC");
    await press("Make the key");
    await screen.findByText("The key is made");
    expect(sent().payload.Attributes).toMatchObject({
      CryptographicAlgorithm: "DES3",
      CryptographicParameters: { BlockCipherMode: "CBC", PaddingMethod: "PKCS5" },
    });
  });

  test("that is refused says why until what it speaks of is changed, or anything if it speaks of nothing", async () => {
    let why = "an object of this server has that Name";
    draw(<CreateKeyScreen />, { "POST /api/v1/kmip": () => ({ json: refusedFor(why) }) });
    const name = await screen.findByRole("textbox", { name: "Name" });
    await userEvent.type(name, "payroll");
    const refusal = async () => {
      await press("Make the key");
      expect(await screen.findByRole("alert")).toHaveTextContent(why);
    };
    await refusal();
    await userEvent.click(screen.getByRole("checkbox", { name: "WrapKey" }));
    expect(screen.getByRole("alert")).toBeInTheDocument();
    await userEvent.type(name, "2");
    expect(screen.queryByRole("alert")).toBeNull();
    why = "the backend is asleep";
    await refusal();
    await userEvent.click(screen.getByRole("checkbox", { name: "UnwrapKey" }));
    expect(screen.queryByRole("alert")).toBeNull();
  });

  test("whose answer never came goes on saying that it may have been made, whatever is changed", async () => {
    draw(<CreateKeyScreen />, {
      "POST /api/v1/kmip": () => Promise.reject(new TypeError("no network")),
    });
    const name = await screen.findByRole("textbox", { name: "Name" });
    await press("Make the key");
    const silent = "There is no answer, and it is not known whether it was done";
    expect(await screen.findByText(silent)).toBeVisible();
    await userEvent.type(name, "2");
    expect(screen.getByText(silent)).toBeVisible();
  });

  test("of an HMAC has the usual lengths of its hash first, and a length that is refused says so", async () => {
    const refused = refusedFor("the backend does not make HMAC-SHA512 of 7 bits");
    draw(<CreateKeyScreen />, { "POST /api/v1/kmip": { json: refused } });
    await userEvent.selectOptions(
      await screen.findByRole("combobox", { name: "Algorithm" }),
      "HMAC_SHA512",
    );
    const lengths = screen.getByRole("combobox", { name: "Length" });
    expect(lengths).toHaveValue("512");
    expect(
      within(lengths)
        .getAllByRole("option")
        .map((it) => it.textContent),
    ).toEqual(["512 bits", "1024 bits", "Another"]);
    await userEvent.selectOptions(lengths, "Another");
    const box = screen.getByRole("textbox", { name: "Length" });
    // Which it takes is of the backend, and it is not said as if it were known.
    expect(box).toHaveAccessibleDescription(/^bits In whole bytes.*The backend has the last word/);
    expect(box).not.toHaveAccessibleDescription(/at least/i);
    await userEvent.type(box, "7");
    await press("Make the key");
    expect(await screen.findByText(/^The server refused this length/)).toBeInTheDocument();
    expect(box).toBeInvalid();
    await userEvent.type(box, "2");
    expect(screen.queryByText(/^The server refused this length/)).toBeNull();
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

  test("for nothing is not sent, and it says what is missing", async () => {
    const { asked } = draw(<CreateKeyScreen />);
    const encrypt = await screen.findByRole("checkbox", { name: "Encrypt" });
    await userEvent.click(encrypt);
    await userEvent.click(screen.getByRole("checkbox", { name: "Decrypt" }));
    expect(screen.getByText("At least one is needed.")).toBeInTheDocument();
    await press("Make the key");
    expect(encrypt).toBeInvalid();
    expect(asked.some(({ method }) => method === "POST")).toBe(false);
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
  expect(
    screen.getByText(
      "Two 3072-bit RSA keys: the public one encrypts and the private one decrypts.",
    ),
  ).toBeInTheDocument();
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
  // Each is activated by itself, and one with no name is called by what it is.
  expect(screen.getAllByRole("button", { name: "Activate it" })).toHaveLength(2);
  expect(screen.getByRole("heading", { name: "invoices" })).toBeInTheDocument();
  expect(screen.getByRole("heading", { name: "The public key" })).toBeInTheDocument();
  expect(screen.getAllByText("Not active yet")).toHaveLength(2);
  await expectAccessible(container);

  await press("Make another pair");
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
    expect(await screen.findByRole("alert")).toHaveTextContent("The server has the certificate");
    expect(sent().payload).toMatchObject({
      ObjectType: "Certificate",
      Attributes: { CryptographicUsageMask: "Verify" },
      Certificate: {
        CertificateType: "X_509",
        CertificateValue: expect.stringMatching(/^30820187/) as string,
      },
    });
    // The form begins again, with nothing of what was sent.
    await press("Register another");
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
    expect(screen.getByText("A 128-bit AES key, to encrypt and decrypt.")).toBeInTheDocument();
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
      "GET /api/v1/objects?owner=operators&name=payroll&state=Destroyed": {
        json: example("listObjects"),
      },
    });
    await userEvent.type(await screen.findByRole("textbox", { name: "Name" }), "payroll");
    await userEvent.selectOptions(screen.getByRole("combobox", { name: "State" }), "Destroyed");
    await userEvent.click(screen.getByText("More to look for"));
    fireEvent.change(await screen.findByLabelText("Made from"), {
      target: { value: "2026-12-01T00:00:00" },
    });
    await press("Find");
    const table = await screen.findByRole("table", { name: /^Objects of the client operators/ });
    const row = within(table).getByRole("row", { name: /^payroll 2026/ });
    expect(row).toHaveTextContent("Active");
    expect(row).toHaveTextContent("AES 256");
    expect(row).toHaveTextContent("6f0c3a52-9d1e-4c7b-8a25-0be3f1d4c960");
    expect(screen.getByText("1 of 6 said")).toBeInTheDocument();
    expect(within(table).getAllByRole("link")[0]).toHaveAttribute(
      "href",
      "/objects/6f0c3a52-9d1e-4c7b-8a25-0be3f1d4c960",
    );
    expect(screen.getByText("2 in all.")).toBeInTheDocument();
    // Whoever goes to one of them and comes back finds the search written.
    expect(where()).toMatch(/^\/\?name=payroll&state=Destroyed&from=2026-1/);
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

  test("that comes in the address is written and not asked for, until somebody says so", async () => {
    const { asked } = draw(
      <FindScreen />,
      {
        "POST /api/v1/kmip": { json: exampleKmip("Locate") },
        "GET /api/v1/objects?owner=operators&name=payroll": { json: example("listObjects") },
      },
      { at: "/kmip/find?name=payroll" },
    );
    expect(await screen.findByRole("textbox", { name: "Name" })).toHaveValue("payroll");
    expect(screen.getByText("This search was not asked for again")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Find" })).toBeNull();
    expect(asked.filter(({ method }) => method === "POST")).toHaveLength(0);
    await press("Search again");
    expect(await screen.findByRole("table")).toBeInTheDocument();
    expect(screen.queryByText("This search was not asked for again")).toBeNull();
    expect(screen.getByRole("button", { name: "Find" })).toBeInTheDocument();
  });

  test("comes in pages, says why the next one did not come, and says when there is none", async () => {
    const ids = Array.from({ length: 50 }, (_, at) => `key-${at}`);
    let answer: Answers[string] = found(ids, 51);
    const { sent } = draw(<FindScreen />, {
      "POST /api/v1/kmip": () => answer as { json: unknown },
      "GET /api/v1/objects?owner=operators": { json: { ...example("listObjects"), next: null } },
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

  test("asks by itself for the names that are behind other pages, and a range the other way round is an error", async () => {
    const [object] = example("listObjects").items;
    const page = (items: unknown[], next: string | null) => ({
      json: { ...example("listObjects"), items, next },
    });
    const { asked } = draw(<FindScreen />, {
      "POST /api/v1/kmip": found(["far", "gone"], 2),
      "GET /api/v1/objects?owner=operators": page([], "2"),
      "GET /api/v1/objects?owner=operators&cursor=2": page([], "3"),
      "GET /api/v1/objects?owner=operators&cursor=3": page(
        [{ ...object, id: "far", names: ["far away"] }],
        null,
      ),
    });
    await userEvent.click(await screen.findByRole("button", { name: "Find" }));
    expect(await screen.findByRole("link", { name: /far away/ })).toBeInTheDocument();
    // What the list has not, whole, has no page.
    expect(screen.getAllByText("Not in the list of objects").length).toBeGreaterThan(0);
    expect(screen.queryByRole("link", { name: /gone/ })).toBeNull();
    const before = asked.length;
    await userEvent.click(screen.getByText("More to look for"));
    const write = (label: string, value: string) =>
      fireEvent.change(screen.getByLabelText(label), { target: { value } });
    write("Made from", "2026-12-02T00:00:00");
    write("Made until", "2026-12-01T00:00:00");
    await press("Find");
    expect(screen.getByLabelText("Made until")).toBeInvalid();
    expect(asked).toHaveLength(before);
  });

  test("for users says that they are not objects of the list, and what its address has wrong", async () => {
    const { asked } = draw(
      <FindScreen />,
      { "POST /api/v1/kmip": found(["user-1"], 1) },
      { at: "/kmip/find?type=User&state=active&from=yesterday" },
    );
    expect(await screen.findByText(/it is left out: state=active, from=yesterday$/)).toBeVisible();
    await press("Search again");
    expect((await screen.findAllByText("Not in the list of objects")).length).toBeGreaterThan(0);
    expect(screen.queryByRole("link", { name: /user-1/ })).toBeNull();
    expect(asked.some(({ path }) => path.startsWith("/api/v1/objects"))).toBe(false);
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
        // The keys of the client are all of those that the example has, whatever they are for.
        ...(usage !== undefined && { [objects(usage)]: keys }),
        "POST /api/v1/kmip": { json: exampleKmip(name) },
      },
      at(name),
    );
    await screen.findByRole("heading", { level: 1 });
    await waitFor(() => {
      expect(container.querySelector("form")).not.toBeNull();
    });
    const [first] = keys.json.items.filter((it) => of?.types.includes(it.object_type));
    if (usage !== undefined)
      await userEvent.click(await screen.findByRole("radio", { name: first?.names[0] ?? "" }));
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
    if (usage !== undefined) expect(payload.UniqueIdentifier).toBe(first?.id);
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
    expect(await screen.findByRole("radio", { name: "payroll" })).toBeChecked();
  });

  test("is chosen among the first of many, and one count says what was looked at", async () => {
    const [object] = example("listObjects").items;
    const many = Array.from({ length: 50 }, (_, at) => ({
      ...object,
      id: `id-${at}`,
      names: [`key ${at}`],
      state: at < 4 ? "Destroyed" : "Active",
    }));
    draw(
      <UseScreen />,
      { [objects("Encrypt")]: { json: { ...example("listObjects"), items: many, next: "2" } } },
      at("Encrypt"),
    );
    expect(await screen.findAllByRole("radio")).toHaveLength(6);
    expect(
      screen.getByText(/^Looked at the newest 50 of operators with Encrypt among their uses/),
    ).toBeVisible();
    expect(screen.queryByText(/46|50 shown/)).toBeNull();
  });

  test.each(["Encrypt", "Decrypt"])(
    "that says no mode is told where to choose one: %s",
    async (operation) => {
      const why = "a Block Cipher Mode is needed: neither the request nor the key has one";
      const [object] = example("listObjects").items;
      const items = [{ ...object, id: "a-1", names: ["payroll"], state: "Active" }];
      language.choose("es");
      draw(
        <UseScreen />,
        {
          [objects(operation)]: { json: { ...example("listObjects"), items } },
          "POST /api/v1/kmip": { json: refusedFor(why) },
        },
        at(operation),
      );
      await userEvent.click(await screen.findByRole("radio", { name: "payroll" }));
      const [box] = screen.getAllByRole("textbox", { name: /^(Texto|Lo que se cifró|Los bytes)/ });
      if (box === undefined) throw new Error("There is nowhere to write.");
      await userEvent.type(box, "00");
      await press(operation === "Encrypt" ? "Cifrar" : "Descifrar");
      const alert = await screen.findByRole("alert");
      expect(alert).toHaveTextContent("Se elige en «De otra forma que la que dice la clave».");
      expect(alert).toHaveTextContent(why);
      expect(screen.getByText("De otra forma que la que dice la clave")).toBeInTheDocument();
    },
  );

  test("is found by its name among many, and one that is not active says what comes of it", async () => {
    const [object] = example("listObjects").items;
    if (object === undefined) throw new Error("The example has no objects.");
    const many = Array.from({ length: 9 }, (_, at) => ({
      ...object,
      id: `id-${at}`,
      names: [`key ${at}`],
      state: at === 0 ? "Deactivated" : "Active",
    }));
    const gone = { ...object, id: "gone", names: ["key gone"], state: "Destroyed" };
    const { container } = draw(
      <UseScreen />,
      {
        [objects("Encrypt")]: { json: { ...example("listObjects"), items: [gone, ...many] } },
      },
      at("Encrypt"),
    );
    expect(await screen.findAllByRole("radio")).toHaveLength(6);
    expect(screen.queryByRole("radio", { name: "key 0" })).toBeNull();
    expect(screen.getByText(/^9 keys can do it/)).toBeInTheDocument();
    await userEvent.type(screen.getByRole("searchbox"), "KEY 0");
    await userEvent.click(screen.getByRole("radio", { name: "key 0" }));
    expect(screen.getByText(/^Its state is “Deactivated”, and only an active key/)).toBeVisible();
    // What is chosen stays in sight, whatever is looked for after.
    await userEvent.clear(screen.getByRole("searchbox"));
    await userEvent.type(screen.getByRole("searchbox"), "nothing");
    expect(screen.getByRole("radio")).toBeChecked();
    await expectAccessible(container);
    await press("Write its identifier");
    expect(screen.getByRole("textbox", { name: /^Key/ })).toHaveValue("id-0");
    expect(screen.getByRole("button", { name: "Choose it from the list" })).toHaveFocus();
    await userEvent.type(screen.getByRole("textbox", { name: /^Key/ }), "9");
    await press("Choose it from the list");
    for (const radio of screen.getAllByRole("radio")) expect(radio).not.toBeChecked();
    // With none to choose the form is not sent.
    await userEvent.type(screen.getByRole("searchbox"), "nothing");
    expect(screen.getByRole("searchbox")).toBeInvalid();
    expect(screen.getByRole("searchbox")).toHaveAccessibleDescription(/^No key that came/);
  });

  test("that is written says whose it is and how it is, though it came without its dashes", async () => {
    const [object] = example("listObjects").items;
    if (object === undefined) throw new Error("The example has no objects.");
    const some = [
      { ...object, id: "a-1", names: ["payroll"], state: "Active" },
      { ...object, id: "b-2", names: ["wages"], state: "Deactivated" },
      { ...object, id: "c-3", names: ["lost"], state: "Active", key_gone: true },
    ].map((it) => ({ ...it, object_type: "SymmetricKey" }));
    draw(
      <UseScreen />,
      { [objects("Encrypt")]: { json: { ...example("listObjects"), items: some } } },
      at("Encrypt"),
    );
    await screen.findAllByRole("radio");
    expect(screen.getByText(/^Not in the list.*1 whose key the backend no longer/)).toBeVisible();
    await press("Write its identifier");
    const box = screen.getByRole("textbox", { name: /^Key/ });
    await userEvent.type(box, "A1");
    expect(screen.getByText("It is payroll.")).toBeInTheDocument();
    expect(screen.queryByText(/only an active key does this/)).toBeNull();
    await userEvent.clear(box);
    await userEvent.type(box, "b-2");
    expect(screen.getByText("It is wages.")).toBeInTheDocument();
    expect(screen.getByText(/^Its state is “Deactivated”, and only an active key/)).toBeVisible();
    await userEvent.clear(box);
    await userEvent.type(box, "c-3");
    expect(screen.getByText(/^The backend no longer has this key/)).toBeInTheDocument();
  });

  test("that has the use and cannot be used any more is told apart from there being none", async () => {
    const [object] = example("listObjects").items;
    if (object === undefined) throw new Error("The example has no objects.");
    const dead = ["1", "2"].map((id) => ({
      ...object,
      id,
      object_type: "SymmetricKey",
      state: "Destroyed",
    }));
    const { unmount } = draw(
      <UseScreen />,
      { [objects("Encrypt")]: { json: { ...example("listObjects"), items: dead } } },
      at("Encrypt"),
    );
    await waitFor(async () => {
      expect(await screen.findByLabelText(/^Key/)).toHaveAccessibleDescription(
        "The keys of operators that have Encrypt among their uses cannot be used any more: 2 destroyed.",
      );
    });
    unmount();
    // Those that wait to be active are there, and it is said that none of them can yet.
    const idle = dead.map((it) => ({ ...it, state: "PreActive" }));
    draw(
      <UseScreen />,
      { [objects("Encrypt")]: { json: { ...example("listObjects"), items: idle } } },
      at("Encrypt"),
    );
    expect(await screen.findAllByRole("radio")).toHaveLength(2);
    expect(screen.getByText(/^None can do it now.*2 are not active\.$/)).toBeInTheDocument();
  });

  test("leaves what was given beside what came back, and nowhere else: not in the address nor in the browser", async () => {
    const kept = vi.spyOn(Storage.prototype, "setItem");
    const { unmount } = draw(
      <UseScreen />,
      { [objects("Encrypt")]: keys, "POST /api/v1/kmip": { json: exampleKmip("Encrypt") } },
      at("Encrypt", `?object=${key}`),
    );
    const box = await screen.findByRole("textbox", { name: "The bytes: Text" });
    await userEvent.type(box, "a small text");
    await press("Encrypt");
    await screen.findByRole("alert");
    expect(box).toHaveValue("a small text");
    expect(where()).toBe(`/kmip/use/Encrypt?object=${key}`);
    // Of the two that a browser has.
    expect(kept).not.toHaveBeenCalled();
    // Who goes away and comes back finds nothing of it.
    unmount();
    draw(<UseScreen />, { [objects("Encrypt")]: keys }, at("Encrypt", `?object=${key}`));
    expect(await screen.findByRole("textbox", { name: "The bytes: Text" })).toHaveValue("");
  });

  test("may be in another page of the list, and then it is not said that there is none", async () => {
    const page = example("listObjects");
    draw(
      <UseScreen />,
      {
        [objects("Sign")]: { json: { ...page, items: [], next: "more" } },
        [`${objects("Sign")}&cursor=more`]: { json: { ...page, next: null } },
      },
      at("Sign"),
    );
    await userEvent.click(await screen.findByRole("button", { name: "Show more" }));
    expect(await screen.findByRole("radio", { name: "invoices 2026" })).toBeInTheDocument();
  });

  test("gives to the opposite operation what it gave, what it was given and the key", async () => {
    const { sent } = draw(
      <UseScreen />,
      {
        [objects("Encrypt")]: keys,
        [objects("Decrypt")]: keys,
        "POST /api/v1/kmip": { json: exampleKmip("Encrypt") },
      },
      at("Encrypt", `?object=${key}`),
    );
    const box = await screen.findByRole("textbox", { name: "The bytes: Text" });
    await userEvent.type(box, "a");
    await press("Encrypt");
    await userEvent.click(await screen.findByRole("button", { name: "Decrypt this" }));
    expect(await screen.findByRole("heading", { level: 1, name: "Decrypt" })).toBeInTheDocument();
    // Nothing of it goes in the address.
    expect(where()).toBe("/kmip/use/Decrypt");
    expect(await screen.findByRole("radio", { name: "payroll 2026" })).toBeChecked();
    const answered = kmipChild(exampleKmip("Encrypt"), "BatchItem", "ResponsePayload");
    await press("Decrypt");
    await waitFor(() => {
      expect(sent().operation).toBe("Decrypt");
    });
    for (const tag of ["Data", "IVCounterNonce", "AuthenticatedEncryptionTag"])
      expect(sent().payload[tag]).toBe(kmipChild(answered, tag)?.value);
  });

  test("says that how many bytes were asked for is another number now", async () => {
    draw(
      <UseScreen />,
      { "POST /api/v1/kmip": { json: exampleKmip("RNGRetrieve") } },
      at("RNGRetrieve"),
    );
    await screen.findByRole("textbox", { name: "How many" });
    await press("Ask for them");
    await screen.findByRole("alert");
    expect(screen.queryByText(/^Something was changed after/)).toBeNull();
    await userEvent.type(screen.getByRole("textbox", { name: "How many" }), "0");
    expect(screen.getByText(/^Something was changed after/)).toBeInTheDocument();
  });

  test("of a pair takes the other half with it, by its link", async () => {
    draw(
      <UseScreen />,
      {
        "GET /api/v1/objects/91b2e7d4-05fa-4f63-b1c8-7d2e9a604f13": { json: example("getObject") },
        [objects("Sign")]: keys,
        [objects("Verify")]: keys,
        "POST /api/v1/kmip": { json: exampleKmip("Sign") },
      },
      at("Sign"),
    );
    await userEvent.click(await screen.findByRole("radio", { name: "invoices 2026" }));
    const box = screen.getByRole("textbox", { name: "The bytes: Text" });
    await userEvent.type(box, "a text");
    await press("Sign");
    await screen.findByRole("alert");
    await userEvent.type(box, "s");
    expect(screen.getByText(/^Something was changed after/)).toBeInTheDocument();
    await press("Sign");
    await userEvent.click(
      await screen.findByRole("button", { name: "Verify this with its public key" }),
    );
    expect(await screen.findByRole("radio", { name: "invoices 2026 (public)" })).toBeChecked();
    expect(screen.getByRole("textbox", { name: "The bytes: Text" })).toHaveValue("a texts");
  });

  test("can be written though those of the client did not come, or there is none", async () => {
    let said: Answers[string] = { status: 503, code: "catalogue_unavailable" };
    const view = () =>
      draw(<UseScreen />, { [objects("Sign")]: () => said as { json: unknown } }, at("Sign"));
    const { unmount } = view();
    const box = () => screen.findByLabelText(/^Key/);
    expect(await screen.findByText("Asking which keys can do it")).toBeInTheDocument();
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
    await screen.findByRole("radio", { name: "payroll 2026" });
    // Whoever encrypted with additional data sees that it is asked for.
    expect(screen.getByRole("group", { name: /^Additional data/ })).toBeVisible();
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

  test("that is not in the page that came is asked for by its identifier, however it is written", async () => {
    const [object] = example("listObjects").items;
    if (object === undefined) throw new Error("The example has no objects.");
    const one = {
      ...example("getObject"),
      ...object,
      owner: "operators",
      names: ["far away"],
      attributes: [{ tag: "CryptographicUsageMask", type: "Integer", value: "Encrypt|Decrypt" }],
    };
    const answers = (more: object = {}): Answers => ({
      [objects("Encrypt")]: { json: { ...example("listObjects"), items: [], next: "more" } },
      [`GET /api/v1/objects/${key}`]: { json: { ...one, ...more } },
      "POST /api/v1/kmip": { json: exampleKmip("Encrypt") },
    });
    const { unmount, sent } = draw(
      <UseScreen />,
      answers(),
      at("Encrypt", `?object=${key.toUpperCase().replaceAll("-", "")}`),
    );
    expect(await screen.findByRole("radio", { name: "far away" })).toBeChecked();
    await userEvent.type(screen.getByRole("textbox", { name: "The bytes: Text" }), "a");
    await press("Encrypt");
    await waitFor(() => {
      expect(sent().payload.UniqueIdentifier).toBe(key);
    });
    unmount();
    draw(<UseScreen />, answers({ state: "Deactivated" }), at("Encrypt", `?object=${key}`));
    expect(await screen.findByRole("radio", { name: "far away" })).toBeChecked();
    expect(screen.getByText(/^Its state is “Deactivated”, and only an active key/)).toBeVisible();
    cleanup();
    draw(<UseScreen />, answers({ owner: "app" }), at("Encrypt", `?object=${key}`));
    expect(await screen.findByText(/^It is of the client app/)).toBeInTheDocument();
  });

  test("among more than a page is looked for in the server, by its whole name", async () => {
    const page = example("listObjects");
    const { asked } = draw(
      <UseScreen />,
      {
        [objects("Encrypt")]: { json: { ...page, next: "more" } },
        [`${objects("Encrypt")}&name=far%20away`]: {
          json: { ...page, items: [{ ...page.items[0], id: "far", names: ["far away"] }] },
        },
        [`${objects("Encrypt")}&name=nowhere`]: { json: { ...page, items: [], next: null } },
      },
      at("Encrypt"),
    );
    const box = await screen.findByRole("searchbox");
    const before = asked.length;
    await userEvent.type(box, "far away");
    expect(asked).toHaveLength(before);
    await userEvent.type(box, "{Enter}");
    expect(await screen.findByRole("radio", { name: "far away" })).toBeInTheDocument();
    await userEvent.clear(box);
    await userEvent.type(box, "nowhere");
    await press("Look for this name among all of them");
    await waitFor(() => {
      expect(box).toHaveAccessibleDescription("No key of the client has that whole name.");
    });
  });

  test("gives bytes in hexadecimal, though they could be read, and shows whole what is no secret", async () => {
    draw(
      <UseScreen />,
      {
        [objects("Encrypt")]: keys,
        "POST /api/v1/kmip": {
          json: JSON.parse(
            JSON.stringify(exampleKmip("Encrypt")).replace(
              /("tag":"Data","type":"ByteString","value":")[^"]*/,
              "$1546578742121",
            ),
          ),
        },
      },
      at("Encrypt", `?object=${key}`),
    );
    await userEvent.type(await screen.findByRole("textbox", { name: "The bytes: Text" }), "a");
    await press("Encrypt");
    const shown = await screen.findByRole("region", { name: "The text, encrypted (Data)" });
    expect(shown).toHaveTextContent("546578742121");
    await userEvent.click(screen.getByText("The whole answer, as KMIP gives it"));
    expect((await screen.findAllByText("546578742121")).length).toBeGreaterThan(1);
    expect(screen.queryByText(/^not shown nor copied/)).toBeNull();
  });

  test("that says that a signature is not valid is not a success", async () => {
    const answer = exampleKmip("SignatureVerify");
    const text = JSON.stringify(answer).replace('"Valid"', '"Invalid"');
    draw(
      <UseScreen />,
      { [objects("Verify")]: keys, "POST /api/v1/kmip": { json: JSON.parse(text) as unknown } },
      at("SignatureVerify", `?object=${key}`),
    );
    await screen.findByRole("textbox", { name: /^Key/ });
    for (const box of screen.getAllByRole("textbox")) await userEvent.type(box, "00");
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
  expect(
    screen.getByText("Una clave AES de 256 bits, para cifrar y descifrar."),
  ).toBeInTheDocument();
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
  expect(
    await screen.findByText("La clave no se puede usar hasta que alguien la active."),
  ).toBeInTheDocument();
  expect(screen.getByText("La clave no tiene nombre")).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Activar la clave" })).toBeInTheDocument();
  expect(link("Abrir la clave")).toHaveAttribute("href", expect.stringMatching(/^\/objects\//));
});

test("in Spanish, what is registered is said in its own gender, and a pair is two", async () => {
  language.choose("es");
  const { unmount } = draw(<RegisterScreen />);
  expect(await screen.findByText("Esperará hasta que alguien lo active.")).toBeInTheDocument();
  await userEvent.click(screen.getByRole("radio", { name: "Una clave privada" }));
  expect(screen.getByText("Esperará hasta que alguien la active.")).toBeInTheDocument();
  await userEvent.click(screen.getByRole("radio", { name: "Un secreto, como una contraseña" }));
  expect(
    screen.getByRole("checkbox", { name: "Un programa puede sacar el secreto del servidor" }),
  ).toBeChecked();
  unmount();
  draw(<CreatePairScreen />);
  expect(await screen.findByText("Esperarán hasta que alguien las active.")).toBeInTheDocument();
  expect(screen.getByText("El servidor no dará la clave privada a nadie.")).toBeInTheDocument();
});
