import { afterEach, describe, expect, test, vi } from "vitest";

import type { Schemas } from "#api";
import { language } from "#i18n";
import {
  example,
  exampleKmip,
  expectAccessible,
  fireEvent,
  lastKmip,
  refusedKmip,
  render,
  type Said,
  screen,
  serve,
  userEvent,
  waitFor,
  within,
} from "#test";

import { OperationScreen, OperationsScreen } from "./index";

type Answers = Parameters<typeof serve>[0];

const { operations, ...rest } = example("describeKmip");
const all = operations.map(({ name }) => name);
const described = (version: string) => `GET /api/v1/kmip/description?version=${version}`;
const looks: Answers = {
  "GET /api/v1/kmip": { json: { ...example("getKmip"), operations: all } },
  [described("3.0")]: { json: { ...rest, operations } },
};
const as = { may: ["look", "kmip"] as ("look" | "kmip")[] };

function open(operation: string, answers: Answers = {}, query = "") {
  const asked = serve({ ...looks, ...answers });
  const view = render(<OperationScreen />, {
    at: `/kmip/operations/${operation}${query}`,
    route: "/kmip/operations/:operation",
    as,
  });
  return { ...view, asked, sent: () => lastKmip(asked) };
}

/** Writes something right in each control that asks for it, by what the control is and nothing else. */
async function fill(container: HTMLElement) {
  const form = container.querySelector("form");
  if (form === null) throw new Error("There is no form.");
  const wrong = () =>
    Array.from(
      form.querySelectorAll<HTMLInputElement | HTMLSelectElement>("input, select, textarea"),
    ).find((it) => !it.validity.valid);
  for (let box = wrong(), left = 50; box !== undefined && left > 0; box = wrong(), left -= 1) {
    const value =
      box instanceof HTMLSelectElement
        ? (Array.from(box.options).find((it) => it.value !== "")?.value ?? "")
        : box.type === "datetime-local"
          ? "2026-12-27T18:20:33"
          : "00";
    fireEvent.change(box, { target: { value } });
    await waitFor(() => {
      expect(box.isConnected && !box.validity.valid).toBe(false);
    });
  }
}

afterEach(() => {
  vi.restoreAllMocks();
});

test.each(operations.map((it) => [it.name, it] as const))(
  "%s is asked for with the form of its description, and its answer is read",
  async (name, { request }) => {
    const answer = exampleKmip(name);
    const { container, sent } = open(name, { "POST /api/v1/kmip/operations/*": { json: answer } });
    const send = await screen.findByRole("button", { name: `Send ${name}` });
    await fill(container);
    await userEvent.click(send);
    // What is not undone is asked first.
    const dialog = screen.queryByRole("dialog");
    if (dialog !== null) {
      const box = within(dialog).getByRole("textbox");
      fireEvent.change(box, { target: { value: "00" } });
      await userEvent.click(within(dialog).getByRole("button", { name: `Send ${name}` }));
    }
    expect(["Deactivate", "Destroy", "Obliterate", "Revoke"].includes(name)).toBe(dialog !== null);
    expect(await screen.findByText(`${name}: Success`)).toBeInTheDocument();

    const { operation, version, payload } = sent();
    expect([operation, version]).toEqual([name, "3.0"]);
    for (const { tag, required } of request)
      if (required && tag !== null) expect(payload).toHaveProperty(tag);

    const tree = screen.getByRole("list", { name: "The whole answer, as KMIP gives it" });
    for (const tag of Object.keys(answer))
      expect(within(tree).getAllByText(tag).length).toBeGreaterThan(0);
  },
);

test("the operations of a version are those that the client may ask for, and the others are said", async () => {
  const may = example("getKmip").operations;
  serve({ ...looks, "GET /api/v1/kmip": { json: example("getKmip") } });
  const { container } = render(<OperationsScreen />, { at: "/kmip/operations", as });
  const table = await screen.findByRole("table", { name: "All the operations" });
  expect(within(table).getAllByRole("link")).toHaveLength(may.length);
  expect(within(table).getByRole("link", { name: "Query" })).toHaveAttribute(
    "href",
    "/kmip/operations/Query?version=3.0",
  );
  expect(screen.getByText(/operators may not ask for them: .*Export/)).toBeInTheDocument();
  await expectAccessible(container);
});

test("an operation is found by its name, however it is written, and by what it does", async () => {
  serve(looks);
  render(<OperationsScreen />, { at: "/kmip/operations", as });
  const search = await screen.findByRole("searchbox", { name: "Look for an operation" });
  expect(await screen.findByText(`${all.length} operations`)).toBeInTheDocument();
  await userEvent.type(search, "re-key key");
  expect(screen.getAllByRole("link", { name: /ReKey/ }).map((it) => it.textContent)).toEqual([
    "ReKeyKeyPair",
  ]);
  await userEvent.clear(search);
  await userEvent.type(search, "random bytes");
  expect(screen.getByRole("link", { name: "RNGRetrieve" })).toBeInTheDocument();
  expect(screen.getByText("Returns random bytes of the server.")).toBeInTheDocument();
  await userEvent.type(search, "x");
  expect(screen.getByText("No operation is like that")).toBeInTheDocument();
});

test("a version that the server does not describe has no forms, and it says so", async () => {
  // The answer of another version is not one: nothing is guessed.
  serve({
    ...looks,
    [described("2.1")]: { json: { ...rest, operations } },
    [described("2.0")]: { json: { ...rest, version: "2.0", operations: [] } },
  });
  render(<OperationsScreen />, { at: "/kmip/operations", as });
  const version = await screen.findByRole("combobox", { name: "Version" });
  for (const other of ["2.1", "2.0"]) {
    await userEvent.selectOptions(version, `KMIP ${other}`);
    expect(
      await screen.findByText(`The server does not describe KMIP ${other}`),
    ).toBeInTheDocument();
    expect(screen.queryByRole("table")).toBeNull();
  }
});

describe("one operation", () => {
  test("goes in the version of the address", async () => {
    const { sent } = open(
      "Query",
      {
        [described("2.1")]: { json: { ...rest, version: "2.1", operations } },
        "POST /api/v1/kmip/operations/*": { json: exampleKmip("Query") },
      },
      "?version=2.1",
    );
    await userEvent.click(await screen.findByRole("checkbox", { name: "QueryOperations" }));
    await userEvent.click(screen.getByRole("button", { name: "Send Query" }));
    await screen.findByText("Query: Success");
    expect(sent()).toEqual({
      operation: "Query",
      version: "2.1",
      payload: { QueryFunction: ["QueryOperations"] },
    });
  });

  test("that is not in this version, or that the client may not ask for, has no form", async () => {
    const { unmount } = open("Ping", {
      [described("3.0")]: {
        json: { ...rest, operations: operations.filter(({ name }) => name !== "Ping") },
      },
    });
    expect(await screen.findByText("KMIP 3.0 has no Ping here")).toBeInTheDocument();
    unmount();
    open("Paint");
    expect(await screen.findByText("operators may not ask for Paint")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /^Send/ })).toBeNull();
  });

  test("has first what it needs, and says how much of the rest is filled", async () => {
    open("Revoke");
    expect(await screen.findByRole("textbox", { name: "UniqueIdentifier" })).toBeRequired();
    expect(screen.queryByText("RevocationReason")).toBeNull();
    const rest = screen.getByText("What may be left out");
    expect(screen.getByText("0 of 2 filled")).toBeInTheDocument();
    await userEvent.click(rest);
    fireEvent.change(await screen.findByLabelText("CompromiseOccurrenceDate"), {
      target: { value: "2026-12-01T00:00:00" },
    });
    expect(screen.getByText("1 of 2 filled")).toBeInTheDocument();
  });

  test("with no answer may have been done, unless it changes nothing", async () => {
    const silent = {
      "POST /api/v1/kmip/operations/*": () => {
        throw new TypeError("the connection was lost");
      },
    };
    const { unmount } = open("Ping", silent);
    await userEvent.click(await screen.findByRole("button", { name: "Send Ping" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("It can be asked for again");
    unmount();
    open("Log", silent);
    await userEvent.type(await screen.findByRole("textbox", { name: "LogMessage" }), "here");
    await userEvent.click(screen.getByRole("button", { name: "Send Log" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("It may have been done.");
  });

  test("that the server says it did not do is not said to be unknown, whichever of its codes says so", async () => {
    // One more in the contract fails the typecheck until it is here.
    const codes: Record<Exclude<Schemas["Problem"]["code"], "kmip_refused">, number> = {
      adoption_refused: 422,
      bad_cursor: 400,
      bad_request: 400,
      busy: 409,
      catalogue_unavailable: 503,
      changes_off: 403,
      configuration_changed: 409,
      configuration_invalid: 422,
      file_not_editable: 409,
      file_not_writable: 409,
      internal: 500,
      kmip_off: 403,
      method_not_allowed: 405,
      no_such_call: 404,
      no_such_operation: 404,
      not_allowed: 403,
      not_compared: 409,
      not_found: 404,
      not_from_the_console: 403,
      not_json: 415,
      not_restored: 409,
      not_signed_in: 401,
      too_large: 413,
      too_many_attempts: 429,
      wrong_user_or_password: 401,
    };
    let said: Said = { status: 500, code: "internal" };
    const { asked } = open("Ping", { "POST /api/v1/kmip/operations/*": () => said });
    const send = await screen.findByRole("button", { name: "Send Ping" });
    for (const [code, status] of Object.entries(codes)) {
      said = { status, code };
      await userEvent.click(send);
      expect(await screen.findByText("Ping was not done")).toBeInTheDocument();
      expect(screen.queryByText(/it is not known/)).toBeNull();
    }
    expect(asked.filter(({ method }) => method === "POST")).toHaveLength(Object.keys(codes).length);
  });

  test("with nothing chosen sends what has to be there, with nothing in it", async () => {
    const { sent } = open("Locate", {
      "POST /api/v1/kmip/operations/Locate?version=3.0": { json: exampleKmip("Locate") },
    });
    await userEvent.click(await screen.findByRole("button", { name: "Send Locate" }));
    await screen.findByText("Locate: Success");
    expect(sent().payload).toEqual({ Attributes: {} });
  });

  test("that the server cannot read says it at the control of the field, and goes to it", async () => {
    const path = "Attributes.CryptographicLength";
    const { container } = open("Locate", {
      "POST /api/v1/kmip/operations/*": {
        status: 400,
        code: "bad_request",
        detail: "a field cannot be",
        errors: [{ path, why: "is not a number of 32 bits" }],
      },
    });
    await userEvent.selectOptions(
      await screen.findByRole("combobox", { name: "Add an attribute" }),
      "CryptographicLength",
    );
    await userEvent.click(screen.getByRole("button", { name: "Add an attribute" }));
    const box = await screen.findByRole("textbox", { name: "CryptographicLength" });
    await userEvent.type(box, "5000000000");
    await userEvent.click(screen.getByRole("button", { name: "Send Locate" }));
    expect(await screen.findByText("Locate was not done")).toBeInTheDocument();
    expect(box).toHaveAccessibleDescription(/is not a number of 32 bits/);
    expect(box).toBeInvalid();
    await userEvent.click(screen.getByRole("button", { name: path }));
    expect(box).toHaveFocus();
    await expectAccessible(container);
  });

  test("that is refused says its status, its reason and its message, and what was written stays", async () => {
    const { container } = open("Get", { "POST /api/v1/kmip/operations/*": refusedKmip() });
    const box = await screen.findByRole("textbox", { name: "UniqueIdentifier" });
    await userEvent.type(box, "a1");
    await userEvent.click(screen.getByRole("button", { name: "Send Get" }));
    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent("KMIP refused it: Get was not done");
    expect(screen.getByRole("group", { name: "KMIP refused it: Get was not done" })).toHaveFocus();
    for (const text of ["OperationFailed", "PermissionDenied"])
      expect(within(alert).getByText(text)).toBeInTheDocument();
    expect(alert).toHaveTextContent("the console gives no secret that is not wrapped");
    expect(box).toHaveValue("a1");
    await expectAccessible(container);
  });

  test("is asked for in Spanish, with the names of the standard and what the server says as it says it", async () => {
    language.choose("es");
    open("Destroy", { "POST /api/v1/kmip/operations/*": refusedKmip("kmip/refused_not_allowed") });
    const summary = await screen.findByText(/^Destruye la clave de un objeto/);
    expect(summary).not.toHaveAttribute("lang");
    expect(screen.getByRole("group", { name: "UniqueIdentifier" })).toHaveAccessibleDescription(
      "El identificador del objeto que se destruye.",
    );
    await userEvent.type(screen.getByRole("textbox", { name: "UniqueIdentifier" }), "a1");
    await userEvent.click(screen.getByRole("button", { name: "Enviar Destroy" }));
    const dialog = await screen.findByRole("dialog", { name: "¿Enviar Destroy?" });
    expect(dialog).toHaveTextContent("Lo que esto hace a un objeto no se deshace.");
    await userEvent.type(within(dialog).getByRole("textbox"), "a1");
    await userEvent.click(within(dialog).getByRole("button", { name: "Enviar Destroy" }));
    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent("KMIP lo ha rechazado: Destroy no se ha hecho");
    expect(alert).toHaveTextContent("PermissionDenied");
  });

  test("that fails before it gets to KMIP says it as any call", async () => {
    open("Ping", { "POST /api/v1/kmip/operations/*": { status: 413, code: "too_large" } });
    await userEvent.click(await screen.findByRole("button", { name: "Send Ping" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("It is too large for the server.");
  });

  test("that is not undone asks for the identifier to be typed, and is not sent until it is", async () => {
    const { asked } = open("Destroy", {
      "POST /api/v1/kmip/operations/*": { json: exampleKmip("Destroy") },
    });
    await userEvent.type(await screen.findByRole("textbox", { name: "UniqueIdentifier" }), "a1");
    await userEvent.click(screen.getByRole("button", { name: "Send Destroy" }));
    const dialog = await screen.findByRole("dialog", { name: "Send Destroy?" });
    expect(dialog).toHaveTextContent("What this does to an object is not undone.");
    const send = within(dialog).getByRole("button", { name: "Send Destroy" });
    expect(send).toBeDisabled();
    await expectAccessible(dialog);
    await userEvent.type(within(dialog).getByRole("textbox", { name: "Type a1 to go on" }), "a1");
    expect(asked.some(({ method }) => method === "POST")).toBe(false);
    await userEvent.click(send);
    expect(await screen.findByText("Destroy: Success")).toBeInTheDocument();
    expect(screen.queryByRole("dialog")).toBeNull();
    // The question gives the focus back to what opened it, and the answer takes it after that.
    expect(screen.getByRole("group", { name: "Destroy: Success" })).toHaveFocus();
  });
});

describe("a secret in an answer", () => {
  const material = "a5".repeat(32);
  const answer = {
    ObjectType: "SymmetricKey",
    UniqueIdentifier: "a1",
    SymmetricKey: {
      KeyBlock: { KeyFormatType: "Raw", KeyValue: { KeyMaterial: material } },
    },
  };

  test("goes to a file, and is neither drawn nor kept", async () => {
    const saved: Blob[] = [];
    vi.stubGlobal(
      "URL",
      Object.assign(URL, {
        createObjectURL: (blob: Blob) => {
          saved.push(blob);
          return "blob:x";
        },
        revokeObjectURL: () => undefined,
      }),
    );
    const files: string[] = [];
    vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(function click(
      this: HTMLAnchorElement,
    ) {
      files.push(this.download);
    });
    const { container } = open("Get", {
      "GET /api/v1/kmip": {
        json: { ...example("getKmip"), operations: all, secret_material: true },
      },
      "POST /api/v1/kmip/operations/*": { json: answer },
    });
    await userEvent.type(await screen.findByRole("textbox", { name: "UniqueIdentifier" }), "a1");
    await userEvent.click(screen.getByRole("button", { name: "Send Get" }));
    const dialog = await screen.findByRole("dialog");
    expect(dialog).toHaveTextContent("It is saved in the file Get.json");
    expect(files).toEqual([]);
    await userEvent.type(within(dialog).getByRole("textbox"), "a1");
    await userEvent.click(within(dialog).getByRole("button", { name: "Send Get" }));
    expect(await screen.findByText(/is in the file Get\.json/)).toBeInTheDocument();
    expect(files).toEqual(["Get.json"]);
    expect(await saved[0]?.text()).toContain(material);
    // It is not only hidden: what would copy the tree does not have it either.
    expect(container.innerHTML).not.toContain(material);
    await userEvent.click(screen.getByText("KeyValue"));
    expect(await screen.findByText(/^not shown nor copied/)).toBeInTheDocument();
  });

  test("is not foreseen when the server lets none out, and is not drawn if it comes all the same", async () => {
    const { container } = open("Get", { "POST /api/v1/kmip/operations/*": { json: answer } });
    await userEvent.type(await screen.findByRole("textbox", { name: "UniqueIdentifier" }), "a1");
    await userEvent.click(screen.getByRole("button", { name: "Send Get" }));
    expect(await screen.findByText("Get: Success")).toBeInTheDocument();
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(container.innerHTML).not.toContain(material);
  });
});
