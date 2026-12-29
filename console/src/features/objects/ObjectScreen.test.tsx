import { afterEach, expect, test, vi } from "vitest";

import { kmipChild, type KmipItem } from "#lib/kmip";
import { language } from "#i18n";
import {
  type Asked,
  example,
  exampleKmip,
  expectAccessible,
  fireEvent,
  refusedKmip,
  render,
  type Said,
  screen,
  serve,
  userEvent,
  waitFor,
  where,
  within,
} from "#test";

import { ObjectScreen } from "./ObjectScreen";
import type { ObjectDetail } from "./operations";

const id = "91b2e7d4-05fa-4f63-b1c8-7d2e9a604f13";
const publicId = "c4d81f07-3b6a-4e92-9f40-15a7be28d6c3";
const one = `GET /api/v1/objects/${id}`;
const trail = `GET /api/v1/audit?object=${id}&tenant=default`;
const kmip = "POST /api/v1/kmip";

/** What is asked by whoever may ask for operations of KMIP. */
const forKmip = {
  "GET /api/v1/kmip": { json: example("getKmip") },
  "GET /api/v1/kmip/description?version=3.0": { json: example("describeKmip") },
};
/** The object of the example, of the client who is here, but for what is said. */
const mine = (more: Partial<ObjectDetail> = {}): Said => ({
  json: { ...example("getObject"), owner: "operators", ...more },
});

function open(at = `/objects/${id}`, may: ("look" | "kmip")[] = ["look", "kmip"]) {
  return render(<ObjectScreen />, { at, route: "/objects/:id", as: { may } });
}

/** Presses a button that asks before. The dialog is what is given. */
async function ask(action: string) {
  await userEvent.click(await screen.findByRole("button", { name: action }));
  return screen.findByRole("dialog");
}

/** Opens a menu and chooses. The dialog is what is given. */
async function choose(action: string, menu = "Actions") {
  await userEvent.click(await screen.findByRole("button", { name: menu }));
  await userEvent.click(screen.getByRole("menuitem", { name: action }));
  return screen.findByRole("dialog");
}

const press = (dialog: HTMLElement, name: string) =>
  userEvent.click(within(dialog).getByRole("button", { name }));

/** The operation that was sent, and its payload. */
function sent(asked: Asked[]) {
  const item = kmipChild(
    asked.find(({ method }) => method === "POST")?.body as KmipItem | undefined,
    "BatchItem",
  );
  return {
    operation: kmipChild(item, "Operation")?.value,
    payload: kmipChild(item, "RequestPayload")?.value,
  };
}
const self = { tag: "UniqueIdentifier", type: "Identifier", value: id };
const name = (value: string) => ({ tag: "Name", type: "TextString", value });

afterEach(() => {
  vi.restoreAllMocks();
});

test("what the object is, with each attribute as it is read, and nothing to do for who only looks", async () => {
  const asked = serve({ [one]: { json: example("getObject") } });
  const { container } = open(undefined, ["look"]);
  expect(await screen.findByRole("heading", { level: 1, name: "invoices 2026" })).toBeVisible();
  expect(screen.getByRole("button", { name: "Private key" })).toHaveAccessibleDescription(
    "PrivateKey",
  );
  expect(screen.getByText("· RSA-3072")).toBeVisible();
  expect(screen.getAllByRole("button", { name: "Active" })[0]).toHaveAccessibleDescription(
    /^It is in use/,
  );
  const life = screen.getByRole("list", { name: "The life of invoices 2026" });
  const [made, active, deactivated] = within(life).getAllByRole("listitem");
  expect(made).toHaveTextContent(/^Made.*Dec 20, 2026/);
  expect(active).toHaveAttribute("aria-current", "step");
  expect(active).toHaveTextContent(/^Active.*Dec 20, 2026/);
  expect(deactivated).toHaveTextContent(/^Deactivated$/);
  // Whose it is and its identifier are in its head, before anything else.
  const owner = screen.getByRole("link", { name: "app" });
  expect(owner).toHaveAttribute("href", "/clients/app");
  expect(owner.compareDocumentPosition(life)).toBe(Node.DOCUMENT_POSITION_FOLLOWING);
  expect(screen.getAllByRole("button", { name: `Copy ${id}` }).length).toBeGreaterThan(0);
  // What its key is in the backend goes before its attributes, which are long.
  const glance = screen.getByRole("region", { name: "At a glance" });
  expect(glance.compareDocumentPosition(screen.getByRole("tablist"))).toBe(
    Node.DOCUMENT_POSITION_FOLLOWING,
  );

  const value = (tag: string) =>
    within(screen.getByRole("table", { name: /^What KMIP says/ })).getByRole("row", {
      name: new RegExp(`^${tag} `),
    });
  expect(value("CryptographicUsageMask")).toHaveTextContent("Sign");
  expect(value("LeaseTime")).toHaveTextContent("1 hour");
  expect(value("Sensitive")).toHaveTextContent("Yes");
  expect(value("ActivationDate")).toHaveTextContent("2026");
  expect(value("Attribute")).toHaveTextContent("AttributeNamedepartment");
  expect(within(value("ShortUniqueIdentifier")).getByRole("button")).toHaveAccessibleName(
    /^Copy D3D5CCD5/,
  );
  expect(screen.queryByRole("button", { name: "Actions" })).toBeNull();
  expect(screen.queryByRole("button", { name: "Add an attribute" })).toBeNull();
  // The audit trail is not asked for until it is looked at, nor KMIP by who may not.
  expect(asked).toHaveLength(1);
  await expectAccessible(container);
});

test("what is secret in an attribute is not drawn, whether KMIP may be asked for or not", async () => {
  const attributes = [
    {
      tag: "CryptographicParameters",
      value: [{ tag: "InputKeyMaterial", type: "ByteString", value: "C0FFEE" }],
    },
  ];
  serve({ [one]: mine({ attributes }), ...forKmip });
  for (const may of [["look"], ["look", "kmip"]] as const) {
    const { container, unmount } = open(undefined, [...may]);
    expect(await screen.findByText("Set, and not shown")).toBeInTheDocument();
    if (may.length > 1) await screen.findByRole("button", { name: "Actions" });
    expect(container.innerHTML).not.toContain("C0FFEE");
    unmount();
  }
});

test("of the object of another client each thing that could be asked says beforehand that the server would refuse it", async () => {
  serve({ [one]: { json: example("getObject") }, ...forKmip });
  open();
  expect(await screen.findByText("This object is of another client: app")).toBeVisible();
  expect(screen.getByText(/^KMIP is asked here as the client operators\./)).toBeVisible();
  const why = "The object is of another client, and the server would refuse it.";
  await userEvent.click(screen.getByRole("button", { name: "Actions" }));
  expect(screen.getByRole("menuitem", { name: "Sign" })).toHaveAccessibleDescription(why);
  const deactivate = screen.getByRole("menuitem", { name: "Deactivate" });
  expect(deactivate).toHaveAttribute("aria-disabled", "true");
  expect(deactivate).toHaveAccessibleDescription(why);
  await userEvent.click(deactivate);
  expect(screen.queryByRole("dialog")).toBeNull();
  await userEvent.keyboard("{Escape}");
  expect(screen.getByRole("button", { name: "Add an attribute" })).toBeDisabled();
  await userEvent.click(screen.getByRole("button", { name: "Actions of Name" }));
  expect(screen.getByRole("menuitem", { name: "Change" })).toHaveAccessibleDescription(why);
});

test("one of another client that waits to be active says it of Activate too", async () => {
  serve({ [one]: { json: { ...example("getObject"), state: "PreActive" } }, ...forKmip });
  open();
  await userEvent.click(await screen.findByRole("button", { name: "Actions" }));
  expect(screen.queryByRole("button", { name: "Activate" })).toBeNull();
  expect(screen.getByRole("menuitem", { name: "Activate" })).toHaveAccessibleDescription(
    "The object is of another client, and the server would refuse it.",
  );
});

test("an object is activated, it is asked for again, and what changed is said", async () => {
  let state: ObjectDetail["state"] = "PreActive";
  const asked = serve({
    [one]: () => mine({ state }),
    [kmip]: () => {
      state = "Active";
      return { json: exampleKmip("Activate") };
    },
    ...forKmip,
  });
  open();
  const dialog = await ask("Activate");
  expect(screen.queryByText(/^This object is of another client/)).toBeNull();
  await expectAccessible(dialog);
  await press(dialog, "Activate");
  expect(await screen.findByText("invoices 2026. Its state is now: Active")).toBeInTheDocument();
  expect(sent(asked)).toEqual({ operation: "Activate", payload: [self] });
  await waitFor(() => {
    expect(asked.filter(({ path }) => path.endsWith(id))).toHaveLength(2);
  });
  expect(screen.queryByRole("dialog")).toBeNull();
  expect(screen.queryByRole("button", { name: "Activate" })).toBeNull();
  await userEvent.click(screen.getByRole("button", { name: "Actions" }));
  expect(screen.getByRole("menuitem", { name: "Deactivate" })).toBeInTheDocument();
});

test("nothing is destroyed until its name is typed, and a refusal is said by its reason", async () => {
  const asked = serve({
    [one]: mine({ state: "Deactivated" }),
    [kmip]: { json: refusedKmip("refused_not_allowed") },
    ...forKmip,
  });
  open();
  const dialog = await choose("Destroy");
  const button = within(dialog).getByRole("button", { name: "Destroy" });
  expect(button).toBeDisabled();
  await userEvent.type(
    within(dialog).getByRole("textbox", { name: "Type invoices 2026 to go on" }),
    "invoices 2026",
  );
  await userEvent.click(button);
  const why = await within(dialog).findByRole("alert");
  expect(why).toHaveTextContent("Permission Denied: this may not be done by who asks, or here.");
  expect(why).toHaveTextContent("this client may not ask for Destroy");
  expect(sent(asked)).toEqual({ operation: "Destroy", payload: [self] });
  // It was not done, so nothing is asked for again.
  expect(asked.filter(({ path }) => path.endsWith(id))).toHaveLength(1);
});

test("an object with no name is revoked by its identifier, with a reason", async () => {
  const asked = serve({
    [one]: mine({ names: [] }),
    [kmip]: { json: exampleKmip("Revoke") },
    ...forKmip,
  });
  open();
  const dialog = await choose("Revoke");
  await userEvent.type(within(dialog).getByRole("textbox", { name: `Type ${id} to go on` }), id);
  await userEvent.selectOptions(
    within(dialog).getByRole("combobox", { name: "RevocationReasonCode" }),
    "KeyCompromise",
  );
  await userEvent.type(
    within(dialog).getByRole("textbox", { name: "RevocationMessage" }),
    "Laptop stolen",
  );
  await press(dialog, "Revoke");
  expect(await screen.findByText(`${id}. Its state is now: Compromised`)).toBeInTheDocument();
  expect(sent(asked)).toEqual({
    operation: "Revoke",
    payload: [
      self,
      {
        tag: "RevocationReason",
        value: [
          { tag: "RevocationReasonCode", type: "Enumeration", value: "KeyCompromise" },
          { tag: "RevocationMessage", type: "TextString", value: "Laptop stolen" },
        ],
      },
    ],
  });
});

test("nothing is revoked without saying why, and what was written is forgotten when it is left", async () => {
  const asked = serve({ [one]: mine(), ...forKmip });
  open();
  let dialog = await choose("Revoke");
  await userEvent.type(
    within(dialog).getByRole("textbox", { name: "Type invoices 2026 to go on" }),
    "invoices 2026",
  );
  await userEvent.type(within(dialog).getByRole("textbox", { name: "RevocationMessage" }), "x");
  expect(within(dialog).getByRole("combobox", { name: "RevocationReasonCode" })).toBeInvalid();
  await press(dialog, "Cancel");
  dialog = await choose("Revoke");
  expect(within(dialog).getByRole("textbox", { name: "RevocationMessage" })).toHaveValue("");
  expect(sent(asked).operation).toBeUndefined();
});

test("a public key is downloaded as a file that any program reads", async () => {
  const files = new Map<string, Blob>();
  let last: Blob;
  URL.createObjectURL = (it) => {
    last = it as Blob;
    return "blob:1";
  };
  URL.revokeObjectURL = () => undefined;
  vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(function click(
    this: HTMLAnchorElement,
  ) {
    files.set(this.download, last);
  });
  const asked = serve({
    [one]: mine({ object_type: "PublicKey", attributes: [], links: [] }),
    [kmip]: { json: exampleKmip("Get") },
    ...forKmip,
  });
  open();
  const dialog = await choose("Download");
  expect(dialog).toHaveTextContent("The file: invoices 2026.pem");
  expect(within(dialog).queryByRole("textbox")).toBeNull();
  await press(dialog, "Download");
  expect(await screen.findByText(/^invoices 2026\.pem was given to the browser/)).toBeVisible();
  expect(await files.get("invoices 2026.pem")?.text()).toMatch(/^-----BEGIN RSA PUBLIC KEY-----/);
  expect(sent(asked)).toEqual({
    operation: "Get",
    payload: [self, { tag: "KeyFormatType", type: "Enumeration", value: "X_509" }],
  });
});

test("a secret is taken out only if the server lets it and its name is typed, and nothing else is saved", async () => {
  const saved = vi.spyOn(HTMLAnchorElement.prototype, "click");
  serve({
    // It answers with a public key, which is not what was asked for.
    [kmip]: { json: exampleKmip("Get") },
    [one]: mine({ object_type: "SymmetricKey", attributes: [], links: [] }),
    ...forKmip,
    "GET /api/v1/kmip": { json: { ...example("getKmip"), secret_material: true } },
  });
  open();
  const dialog = await choose("Take the key out");
  expect(dialog).toHaveTextContent("Whoever has the file has the key");
  expect(within(dialog).getByRole("button", { name: "Take the key out" })).toBeDisabled();
  await userEvent.type(within(dialog).getByRole("textbox"), "invoices 2026");
  await press(dialog, "Take the key out");
  expect(await within(dialog).findByRole("alert")).toHaveTextContent(/^.*is not the server/);
  expect(saved).not.toHaveBeenCalled();
});

test("a pair that is replaced leads to the new one", async () => {
  const made = "f6f57d98-5bb1-4e24-ac11-adc0401d4768";
  const asked = serve({
    [one]: mine(),
    [`GET /api/v1/objects/${made}`]: mine({ id: made, links: [] }),
    [kmip]: { json: exampleKmip("ReKeyKeyPair") },
    ...forKmip,
  });
  open();
  await press(await choose("Replace with a new pair"), "Replace with a new pair");
  expect(
    await screen.findByText("invoices 2026 was replaced. This is the new one."),
  ).toBeInTheDocument();
  await waitFor(() => {
    expect(where()).toBe(`/objects/${made}`);
  });
  expect(sent(asked)).toEqual({ operation: "ReKeyKeyPair", payload: [self] });
});

test("an attribute is taken out by its value", async () => {
  const asked = serve({
    [one]: mine(),
    [kmip]: { json: exampleKmip("DeleteAttribute") },
    ...forKmip,
  });
  open();
  const dialog = await choose("Take out", "Actions of Name");
  expect(dialog).toHaveTextContent("invoices 2026");
  await press(dialog, "Take out");
  expect(await screen.findByText("Name was taken out.")).toBeInTheDocument();
  expect(sent(asked)).toEqual({
    operation: "DeleteAttribute",
    payload: [self, { tag: "CurrentAttribute", value: [name("invoices 2026")] }],
  });
  // What only the server writes has nothing to do.
  expect(screen.queryByRole("button", { name: "Actions of State" })).toBeNull();
});

test("an attribute is changed from what it is to what it will be", async () => {
  const asked = serve({
    [one]: mine(),
    [kmip]: { json: exampleKmip("ModifyAttribute") },
    ...forKmip,
  });
  open();
  const dialog = await choose("Change", "Actions of Name");
  const box = within(dialog).getByRole("textbox", { name: "Name" });
  expect(box).toHaveValue("invoices 2026");
  await userEvent.clear(box);
  await userEvent.type(box, "invoices 2027");
  await press(dialog, "Change");
  expect(await screen.findByText("Name was changed.")).toBeInTheDocument();
  expect(sent(asked)).toEqual({
    operation: "ModifyAttribute",
    payload: [
      self,
      { tag: "CurrentAttribute", value: [name("invoices 2026")] },
      { tag: "NewAttribute", value: [name("invoices 2027")] },
    ],
  });
});

test("an attribute is added, of those that the object may have", async () => {
  const asked = serve({
    [one]: mine(),
    [kmip]: { json: exampleKmip("AddAttribute") },
    ...forKmip,
  });
  open();
  await userEvent.click(await screen.findByRole("button", { name: "Add an attribute" }));
  const dialog = await screen.findByRole("dialog");
  const which = within(dialog).getByRole("combobox", { name: "Which attribute" });
  expect(within(which).queryByRole("option", { name: "State" })).toBeNull();
  await userEvent.selectOptions(which, "Comment");
  await userEvent.type(within(dialog).getByRole("textbox", { name: "Comment" }), "of 2026");
  await press(dialog, "Add an attribute");
  expect(await screen.findByText("Comment was added.")).toBeInTheDocument();
  expect(sent(asked)).toEqual({
    operation: "AddAttribute",
    payload: [
      self,
      { tag: "NewAttribute", value: [{ tag: "Comment", type: "TextString", value: "of 2026" }] },
    ],
  });
});

const mask = (value: string) => ({
  attributes: [{ tag: "CryptographicUsageMask", type: "Integer", value }],
});

test("what a key is used for is in the actions, first and under its title", async () => {
  serve({ [one]: mine(), ...forKmip });
  open();
  await userEvent.click(await screen.findByRole("button", { name: "Actions" }));
  const [first] = screen.getAllByRole("menuitem");
  expect(first).toHaveTextContent("Sign");
  expect(screen.getByText("Use it")).toBeVisible();
  // Its mask has nothing else.
  expect(screen.queryByRole("menuitem", { name: "Encrypt" })).toBeNull();
});

test.each<[string, Partial<ObjectDetail>, RegExp, boolean]>([
  ["not active yet", { state: "PreActive" }, /^It is not active yet/, false],
  ["deactivated", { state: "Deactivated" }, /^It is no longer active: only for/, true],
  ["destroyed", { state: "Destroyed" }, /^It is destroyed/, false],
])("a use of a key that is %s says why", async (_, more, why, can) => {
  serve({ [one]: mine({ ...more, ...mask("Decrypt") }), ...forKmip });
  open();
  await userEvent.click(await screen.findByRole("button", { name: "Actions" }));
  const decrypt = screen.getByRole("menuitem", { name: "Decrypt" });
  expect(decrypt).toHaveAccessibleDescription(why);
  expect(decrypt.getAttribute("aria-disabled")).toBe(can ? null : "true");
});

test("what the client may not ask for is said beside what it may", async () => {
  const operations = example("getKmip").operations.filter((it) => it !== "Encrypt");
  serve({
    [one]: mine(mask("Encrypt|Decrypt")),
    ...forKmip,
    "GET /api/v1/kmip": { json: { ...example("getKmip"), operations } },
  });
  open();
  await userEvent.click(await screen.findByRole("button", { name: "Actions" }));
  expect(screen.getByRole("menuitem", { name: "Encrypt" })).toHaveAccessibleDescription(
    "The client operators may not ask for it.",
  );
  expect(screen.getByRole("menuitem", { name: "Decrypt" })).not.toHaveAttribute("aria-disabled");
});

test("an action that cannot be done now is in the menu with its reason, and does nothing", async () => {
  serve({ [one]: mine(), ...forKmip });
  open();
  await userEvent.click(await screen.findByRole("button", { name: "Actions" }));
  const destroy = screen.getByRole("menuitem", { name: "Destroy" });
  expect(destroy).toHaveAccessibleDescription(/^An object that is active is not destroyed/);
  await userEvent.click(destroy);
  expect(screen.queryByRole("dialog")).toBeNull();
});

test("the attributes are in groups, and one is found by its name or by its value", async () => {
  serve({ [one]: mine() });
  open(undefined, ["look"]);
  const table = await screen.findByRole("table", { name: /^What KMIP says/ });
  const rows = () => within(table).getAllByRole("row");
  const { attributes } = example("getObject");
  // The titles of the columns, and those of the six groups.
  expect(rows()).toHaveLength(1 + 6 + attributes.length);
  expect(within(table).getByRole("rowheader", { name: "Protection of the key" })).toBeVisible();
  const search = screen.getByRole("searchbox", { name: "Find an attribute" });
  await userEvent.type(search, "usage mask");
  expect(rows().map((it) => it.textContent)).toEqual([
    "NameValue",
    "Cryptography",
    "CryptographicUsageMaskSign",
  ]);
  await userEvent.type(search, "x");
  expect(screen.getByText("The object has no attribute like that")).toBeInTheDocument();
});

test("the links go to what is there, and the part that is seen is in the address", async () => {
  const links = [
    { type: "PublicKeyLink", id: publicId, exists: true },
    { type: "CertificateLink", id: "gone", exists: false },
  ];
  serve({ [one]: mine({ links }) });
  open(`/objects/${id}?mock=x`, ["look"]);
  await userEvent.click(await screen.findByRole("tab", { name: "Links" }));
  expect(where()).toBe(`/objects/${id}?mock=x&part=links`);
  const table = screen.getByRole("table", { name: /^The objects that this one/ });
  expect(within(table).getByRole("link", { name: publicId })).toHaveAttribute(
    "href",
    `/objects/${publicId}`,
  );
  expect(within(table).getByRole("row", { name: /PublicKeyLink/ })).toHaveTextContent(
    "It is there",
  );
  const gone = within(table).getByRole("row", { name: /CertificateLink/ });
  expect(gone).toHaveTextContent("It is not there");
  expect(within(gone).queryByRole("link")).toBeNull();
});

test("an object with no links says what they would be", async () => {
  serve({ [one]: mine({ links: [], key: null }) });
  open(`/objects/${id}?part=links`, ["look"]);
  expect(await screen.findByText("It is tied to no object")).toBeInTheDocument();
  expect(screen.getByText(/^None: the catalogue has the object whole/)).toBeInTheDocument();
  expect(screen.queryByText("Name of its key in the backend")).toBeNull();
});

test("its lines of the audit trail are asked for when they are looked at", async () => {
  const [first, second, , failed] = example("listAuditLines").items;
  const items = [first, failed, { ...second, outcome: null }];
  const asked = serve({
    [one]: mine(),
    [trail]: { json: { ...example("listAuditLines"), items, next: null } },
  });
  const { container } = open(undefined, ["look"]);
  const tab = await screen.findByRole("tab", { name: "Audit trail" });
  expect(asked).toHaveLength(1);
  await userEvent.click(tab);
  const list = await screen.findByRole("list", { name: "Audit trail" });
  expect(list).toHaveTextContent("console: getObject");
  expect(list).toHaveTextContent("vera, of operators");
  expect(list).toHaveTextContent("Failed");
  expect(list).toHaveTextContent("About to be tried");
  expect(screen.getByRole("link", { name: "See it in the audit trail" })).toHaveAttribute(
    "href",
    `/audit?object=${id}`,
  );
  await expectAccessible(container);
});

test("the audit trail may have nothing of it, or not come", async () => {
  let answer: Said = { status: 503, code: "catalogue_unavailable" };
  serve({ [one]: mine(), [trail]: () => answer });
  open(`/objects/${id}?part=trail`, ["look"]);
  expect(
    await screen.findByText("Could not load the lines of the audit trail"),
  ).toBeInTheDocument();
  answer = { json: { items: [], next: null, looked_at: 0, back_to: null } };
  await userEvent.click(screen.getByRole("button", { name: "Try again" }));
  expect(await screen.findByText("The audit trail has nothing of this object")).toBeInTheDocument();
});

test("it is coming, and it is not there", async () => {
  let answer: (said: Said) => void = () => undefined;
  serve({ [one]: () => new Promise((done) => (answer = done)) });
  open(undefined, ["look"]);
  // The title is there before the object is, for the focus.
  expect(screen.getByRole("heading", { level: 1, name: id })).toBeInTheDocument();
  expect(screen.getByText("Loading the object")).toBeInTheDocument();
  answer({ status: 404, code: "not_found" });
  expect(await screen.findByText("Could not load the object")).toBeInTheDocument();
  expect(screen.getByText(/The server does not have it/)).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Try again" })).toBeInTheDocument();
});

test("the object is seen though what can be done to it does not come, or is nothing", async () => {
  let answer: Said = { status: 500, code: "internal" };
  serve({ [one]: mine(), ...forKmip, "GET /api/v1/kmip": () => answer });
  open();
  expect(await screen.findByText("Could not load what can be done to it")).toBeInTheDocument();
  expect(screen.getByRole("table", { name: /^What KMIP says/ })).toBeInTheDocument();
  answer = { json: { ...example("getKmip"), operations: [] } };
  await userEvent.click(screen.getByRole("button", { name: "Try again" }));
  await waitFor(() => {
    expect(screen.queryByText("Could not load what can be done to it")).toBeNull();
  });
  // Only what it is for, and that who is here may not.
  await userEvent.click(screen.getByRole("button", { name: "Actions" }));
  expect(screen.getAllByRole("menuitem").map((it) => it.getAttribute("aria-disabled"))).toEqual([
    "true",
  ]);
});

test("what is out of the ordinary is said first", async () => {
  const [entry] = example("listJournal").items;
  serve({ [one]: mine({ key_gone: true, half_done: entry ?? null }) });
  open(undefined, ["look"]);
  expect(await screen.findByText("The backend no longer has its key")).toBeInTheDocument();
  expect(screen.getByText(/^An operation on it is half done: /)).toBeInTheDocument();
  expect(screen.getByRole("link", { name: "See the journal" })).toHaveAttribute("href", "/journal");
});

test("in Spanish", async () => {
  language.choose("es");
  serve({
    [one]: mine({ state: "PreActive" }),
    [kmip]: { json: exampleKmip("Activate") },
    ...forKmip,
  });
  open();
  const dialog = await ask("Activar");
  expect(dialog).toHaveAccessibleName("¿Activar el objeto?");
  expect(dialog).toHaveTextContent("Operación de KMIP: Activate");
  await press(dialog, "Activar");
  expect(await screen.findByText("invoices 2026. Ahora su estado es: Active")).toBeInTheDocument();
});

/** The same identifier in another tenant. */
const ofAcme: Partial<ObjectDetail> = { tenant: "acme", names: ["theirs"] };

test("one of another tenant is asked for with it, its links keep it, and KMIP is refused beforehand", async () => {
  const asked = serve({
    ...forKmip,
    [`${one}?tenant=acme`]: mine(ofAcme),
    [`GET /api/v1/audit?object=${id}&tenant=acme`]: { json: example("listAuditLines") },
  });
  const { container } = open(`/objects/${id}?tenant=acme`);
  expect(await screen.findByText("Tenant: acme")).toBeInTheDocument();
  // Its owner has the name of who is here, and is not: what one tenant has is not there for another.
  expect(await screen.findByText("This object is of another tenant: acme")).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Activate" })).toBeNull();
  await userEvent.click(screen.getByRole("button", { name: "Actions" }));
  expect(screen.getByRole("menuitem", { name: /^Deactivate/ })).toHaveAccessibleDescription(
    "The object is of the tenant acme, and the server would refuse it.",
  );
  await userEvent.keyboard("{Escape}");
  await expectAccessible(container);

  await userEvent.click(screen.getByRole("tab", { name: "Links" }));
  expect(await screen.findByRole("link", { name: publicId })).toHaveAttribute(
    "href",
    `/objects/${publicId}?tenant=acme`,
  );
  await userEvent.click(screen.getByRole("tab", { name: "Audit trail" }));
  expect(await screen.findByRole("link", { name: "See it in the audit trail" })).toHaveAttribute(
    "href",
    `/audit?object=${id}&tenant=acme`,
  );
  expect(asked.filter(({ path }) => path.startsWith("/api/v1/objects/"))).toHaveLength(1);
});

test("in a server with one tenant nothing says so", async () => {
  serve({ ...forKmip, [one]: mine() });
  open();
  await screen.findByRole("button", { name: "Actions" });
  expect(screen.queryByText(/tenant/i)).toBeNull();
});

test("a name that would be read as another shows what it has, and its dialog asks for what can be typed", async () => {
  const names = ["abc\u202Egnp.exe"];
  serve({ [one]: mine({ names, state: "Active" }), ...forKmip });
  open();
  expect(
    await screen.findByRole("heading", { level: 1, name: "abc‹U+202E›gnp.exe" }),
  ).toBeInTheDocument();
  const dialog = await choose("Deactivate");
  expect(
    within(dialog).getByRole("textbox", {
      name: "Type 9a604f13, the end of its identifier, to go on",
    }),
  ).toBeInTheDocument();
  expect(document.body.textContent).not.toContain("\u202E");
});

test("an attribute that ends the object says so, and asks for its name as to deactivate it", async () => {
  const names = ["payroll"];
  const attributes = [
    { tag: "DeactivationDate", type: "DateTime", value: "2099-01-01T00:00:00Z" },
    { tag: "Sensitive", type: "Boolean", value: false },
  ];
  serve({ [one]: mine({ names, attributes, state: "Active" }), ...forKmip });
  open();
  const dialog = await choose("Change", "Actions of DeactivationDate");
  // There is one attribute, and nothing to choose.
  expect(within(dialog).queryByRole("combobox", { name: "Which attribute" })).toBeNull();
  expect(within(dialog).queryByText(/deactivated at once/)).toBeNull();
  const date = within(dialog).getByLabelText(/^DeactivationDate/);
  fireEvent.change(date, { target: { value: "2020-01-01T00:00:00" } });
  expect(within(dialog).getByText(/^The object is deactivated at once/)).toBeInTheDocument();
  expect(within(dialog).getByRole("button", { name: "Change" })).toBeDisabled();
  await userEvent.type(
    within(dialog).getByRole("textbox", { name: "Type payroll to go on" }),
    "payroll",
  );
  expect(within(dialog).getByRole("button", { name: "Change" })).toBeEnabled();
});
