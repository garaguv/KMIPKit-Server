import { expect, test } from "vitest";

import { language } from "#i18n";
import {
  act,
  example,
  expectAccessible,
  render,
  screen,
  serve as serveAlone,
  userEvent,
  waitFor,
  where,
  within,
} from "#test";

import { ObjectsScreen } from "./ObjectsScreen";

/** The names of the algorithms come from the plugin, for who may only look. */
const serve: typeof serveAlone = (answers) =>
  serveAlone({ "GET /api/v1/plugin": { json: example("getPlugin") }, ...answers });

const isOfObjects = ({ path }: { path: string }) => path.startsWith("/api/v1/objects");

const all = "GET /api/v1/objects";
const nothing = { items: [], next: null, found: { count: 0, or_more: false } };

test("the objects of every client, each with its state and whose it is, and the way to it", async () => {
  serve({ [all]: { json: example("listObjects") } });
  const { container } = render(<ObjectsScreen />);
  const table = await screen.findByRole("table", { name: "Objects" });
  const row = within(table).getByRole("row", { name: /archive 2024, archive/ });
  expect(row).toHaveTextContent("Deactivated");
  expect(row).toHaveTextContent("AES 256");
  expect(row).toHaveTextContent("Without its key");
  expect(row).toHaveTextContent("reports");
  expect(within(row).getByRole("link")).toHaveAttribute(
    "href",
    "/objects/2a9e46f8-71bc-4a05-8d3e-f6b1092c57ea",
  );
  // One with no name is told by its identifier.
  expect(
    within(table).getByRole("link", { name: "0d78a2e1-5f94-4b3c-a7d6-92eb3c610f58" }),
  ).toBeInTheDocument();
  expect(screen.getByText("9 in all.")).toBeInTheDocument();
  await expectAccessible(container);
});

test("what the address asks for is what the server is asked, and what the filters say", async () => {
  const asked = serve({
    [`${all}?object_type=PrivateKey&state=Active&owner=a%20%2B%20b&length=3072&key_gone=true`]: {
      json: example("listObjects"),
    },
  });
  render(<ObjectsScreen />, {
    at: "/objects?owner=a%20%2B%20b&state=Active&object_type=PrivateKey&length=3072&key_gone=true&part=x",
  });
  await screen.findByRole("table");
  expect(asked.filter(isOfObjects)).toHaveLength(1);
  // Two of them are not in sight, so what has them is open.
  expect(screen.getByText("More filters: 2 in use")).toBeInTheDocument();
  expect(await screen.findByRole("searchbox", { name: "Owner" })).toHaveValue("a + b");
  expect(screen.getByRole("combobox", { name: "State" })).toHaveValue("Active");
  expect(screen.getByRole("textbox", { name: "Length, in bits" })).toHaveValue("3072");
  expect(screen.getByRole("checkbox", { name: "The backend no longer has its key" })).toBeChecked();
  expect(
    screen.getByText(
      "Filtered by Type: PrivateKey, State: Active, Owner: a + b, Length, in bits: 3072, The backend no longer has its key: Yes.",
    ),
  ).toBeInTheDocument();
});

test("what cannot be a filter is not asked for, and is not said to be one", async () => {
  const asked = serve({ [all]: { json: example("listObjects") } });
  render(<ObjectsScreen />, { at: "/objects?state=Asleep&length=-1&key_gone=false&object_type=x" });
  await screen.findByRole("table");
  expect(asked).toHaveLength(1);
  expect(screen.queryByText(/^Filtered by/)).toBeNull();
});

test("the server is asked when it is pressed, and it is written in the address", async () => {
  const asked = serve({
    [all]: { json: example("listObjects") },
    [`${all}?name=payroll%202026&state=Active&usage=Encrypt%7CDecrypt`]: { json: nothing },
  });
  render(<ObjectsScreen />, { at: "/objects?mock=none" });
  await screen.findByRole("table");
  await userEvent.type(screen.getByRole("searchbox", { name: "Name" }), "payroll 2026");
  await userEvent.selectOptions(screen.getByRole("combobox", { name: "State" }), "Active");
  // Whose they are is in sight with the name, the type and the state, and the rest is not.
  expect(screen.getByRole("searchbox", { name: "Owner" })).toBeVisible();
  expect(screen.queryByRole("textbox", { name: "What it may be used for" })).toBeNull();
  await userEvent.click(screen.getByText("More filters"));
  await userEvent.type(
    await screen.findByRole("textbox", { name: "What it may be used for" }),
    "Encrypt|Decrypt",
  );
  expect(asked.filter(isOfObjects)).toHaveLength(1);
  await userEvent.click(screen.getByRole("button", { name: "Search" }));
  expect(await screen.findByText("No object is like that")).toBeInTheDocument();
  expect(where()).toBe("/objects?mock=none&name=payroll+2026&state=Active&usage=Encrypt%7CDecrypt");

  await userEvent.click(screen.getByRole("button", { name: "Clear the filters" }));
  expect(await screen.findByRole("table")).toBeInTheDocument();
  expect(where()).toBe("/objects?mock=none");
  expect(screen.getByRole("searchbox", { name: "Name" })).toHaveValue("");
});

test("one filter is taken away, and the rest stay", async () => {
  serve({
    [`${all}?state=Active&owner=app`]: { json: example("listObjects") },
    [`${all}?owner=app`]: { json: example("listObjects") },
  });
  render(<ObjectsScreen />, { at: "/objects?state=Active&owner=app" });
  await userEvent.click(screen.getByRole("button", { name: "Take away State: Active" }));
  expect(where()).toBe("/objects?owner=app");
  expect(screen.getByRole("combobox", { name: "State" })).toHaveValue("");
  expect(await screen.findByRole("table")).toBeInTheDocument();
});

test("there is more, and Refresh begins again by the first page", async () => {
  const { items } = example("listObjects");
  const first = { items: items.slice(0, 2), next: "c2", found: { count: 5, or_more: true } };
  const asked = serve({
    [all]: { json: first },
    [`${all}?cursor=c2`]: { json: { items: items.slice(2, 4), next: "c3", found: null } },
  });
  render(<ObjectsScreen />);
  expect(await screen.findByText("2 shown, of 5 or more.")).toBeInTheDocument();
  await userEvent.click(screen.getByRole("button", { name: "Show more" }));
  expect(await screen.findByText("4 shown, of 5 or more.")).toBeInTheDocument();
  await userEvent.click(screen.getByRole("button", { name: "Refresh" }));
  await screen.findByText("2 shown, of 5 or more.");
  expect(asked.map(({ path }) => path)).toEqual([
    "/api/v1/objects",
    "/api/v1/objects?cursor=c2",
    "/api/v1/objects",
  ]);
});

test("it is coming, it failed, and there is none", async () => {
  let answer: (said: { json: unknown } | { status: number; code: string }) => void = () =>
    undefined;
  serve({ [all]: () => new Promise((done) => (answer = done)) });
  render(<ObjectsScreen />);
  expect(screen.getByText("Loading the objects")).toBeInTheDocument();
  act(() => {
    answer({ status: 503, code: "catalogue_unavailable" });
  });
  expect(await screen.findByText("Could not load the objects")).toBeInTheDocument();
  expect(screen.getByText(/The catalogue of the server does not answer/)).toBeInTheDocument();
  await userEvent.click(screen.getByRole("button", { name: "Try again" }));
  act(() => {
    answer({ json: nothing });
  });
  expect(await screen.findByText("The server has no object")).toBeInTheDocument();
});

test("in Spanish", async () => {
  language.choose("es");
  serve({ [`${all}?state=PreActive&key_gone=true`]: { json: example("listObjects") } });
  render(<ObjectsScreen />, { at: "/objects?state=PreActive&key_gone=true" });
  const table = await screen.findByRole("table", { name: "Objetos" });
  expect(within(table).getByRole("columnheader", { name: "Propietario" })).toBeInTheDocument();
  await waitFor(() => {
    expect(
      screen.getByText(
        "Filtrado por Estado: Todavía no activo, El backend ya no tiene su clave: Sí.",
      ),
    ).toBeInTheDocument();
  });
});

test("where there are several tenants each owner has its own, two objects may have one identifier, and it is a filter", async () => {
  const { items } = example("listObjects");
  serve({
    [all]: { json: example("listObjects") },
    [`${all}?tenant=acme`]: { json: { ...example("listObjects"), items: items.slice(-1) } },
  });
  const { container } = render(<ObjectsScreen />, { at: "/objects" });
  const same = await screen.findAllByRole("link", { name: /^tapes/ });
  expect(same.map((it) => it.getAttribute("href"))).toEqual([
    "/objects/f6c1937b-2ad0-48e5-b46f-e01d85ca3b79",
    "/objects/f6c1937b-2ad0-48e5-b46f-e01d85ca3b79?tenant=acme",
  ]);
  expect(screen.getByRole("cell", { name: "acme-payroll Tenant: acme" })).toBeInTheDocument();
  expect(screen.getAllByText("Tenant: default")).toHaveLength(8);
  await userEvent.type(screen.getByRole("combobox", { name: "Tenant" }), "acme");
  await userEvent.click(screen.getByRole("button", { name: "Search" }));
  expect(where()).toBe("/objects?tenant=acme");
  expect(await screen.findByRole("button", { name: "Take away Tenant: acme" })).toBeInTheDocument();
  await expectAccessible(container);
});

test("in a server with one tenant no word of it is there", async () => {
  const items = example("listObjects").items.filter(({ tenant }) => tenant === "default");
  serve({ [all]: { json: { ...example("listObjects"), items } } });
  render(<ObjectsScreen />, { at: "/objects" });
  await screen.findByRole("table");
  expect(screen.queryByText(/tenant/i)).toBeNull();
});

test("the algorithm and the use are chosen, and what the server finds wrong is at its filter", async () => {
  serve({
    "GET /api/v1/objects?algorithm=AES&length=12": {
      status: 400,
      code: "bad_request",
      detail: "what is asked for cannot be",
      errors: [{ path: "length", why: "must be of a key" }],
    },
    "GET /api/v1/kmip/description?version=3.0": { json: example("describeKmip") },
  });
  render(<ObjectsScreen />, {
    at: "/objects?algorithm=AES&length=12&state=active",
    as: { may: ["look", "kmip"] },
  });
  expect(await screen.findByText(/it is left out: state=active$/)).toBeInTheDocument();
  expect(
    await screen.findByText("what is asked for cannot be: length: must be of a key"),
  ).toBeVisible();
  expect(screen.getByRole("textbox", { name: "Length, in bits" })).toHaveAccessibleDescription(
    /must be of a key/,
  );
  expect(await screen.findByRole("combobox", { name: "Algorithm" })).toHaveValue("AES");
  await userEvent.click(await screen.findByRole("checkbox", { name: "Decrypt" }));
  expect(screen.getByRole("checkbox", { name: "Decrypt" })).toBeChecked();
});

test("for who may only look the algorithms are those of the backend", async () => {
  serve({
    "GET /api/v1/objects": { json: example("listObjects") },
    "GET /api/v1/plugin": { json: example("getPlugin") },
  });
  render(<ObjectsScreen />);
  await userEvent.click(await screen.findByRole("button", { name: "More filters" }));
  const algorithms = await screen.findByRole("combobox", { name: "Algorithm" });
  expect(within(algorithms).getByRole("option", { name: "HMAC_SHA256" })).toBeInTheDocument();
});
