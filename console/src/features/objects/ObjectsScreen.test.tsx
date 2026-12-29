import { afterEach, expect, test, vi } from "vitest";

import { language } from "#i18n";
import {
  act,
  example,
  expectAccessible,
  fireEvent,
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

afterEach(() => {
  vi.useRealTimers();
});

/** The question of the list with these filters, as the page writes it. */
const of = (filters: unknown, more = "") =>
  `${all}?${more}filter=${encodeURIComponent(JSON.stringify(filters))}`;
/** The address of the page with these. */
const at = (filters: unknown) => `/objects?filter=${encodeURIComponent(JSON.stringify(filters))}`;
const active = { field: "state", op: "is", values: ["Active"] };
const bar = () => screen.getByRole("combobox", { name: "Search" });

test("the objects of every client, exactly what each is, its state and whose it is, and the way to it", async () => {
  serve({ [all]: { json: example("listObjects") } });
  const { container } = render(<ObjectsScreen />);
  const table = await screen.findByRole("table", { name: "Objects" });
  // What it is goes beside its name.
  expect(
    within(table)
      .getAllByRole("columnheader")
      .map((it) => it.textContent),
  ).toEqual(["Name", "Type", "State", "Owner", "Made", "Actions"]);
  const row = within(table).getByRole("row", { name: /archive 2024, archive/ });
  for (const said of ["Symmetric key", "· AES-256", "Deactivated", "Without its key", "reports"])
    expect(within(row).getByText(said)).toBeInTheDocument();
  expect(within(row).getByRole("link")).toHaveAttribute(
    "href",
    "/objects/2a9e46f8-71bc-4a05-8d3e-f6b1092c57ea",
  );
  expect(within(table).getByText("· X.509")).toBeInTheDocument();
  expect(within(table).getByText("· Password")).toBeInTheDocument();
  expect(screen.getByText("9 in all.")).toBeInTheDocument();
  await expectAccessible(container);
});

test("a part of a name is asked for with Enter, and is written in the address", async () => {
  const asked = serve({
    [all]: { json: example("listObjects") },
    [of([
      { field: "text", op: "contains", values: ["pay"] },
      { field: "state", op: "is", values: ["Active"] },
    ])]: { json: nothing },
  });
  render(<ObjectsScreen />, { at: "/objects?mock=none" });
  await screen.findByRole("table");
  await userEvent.type(bar(), "pay state: active{Enter}");
  expect(await screen.findByText("No object is like that")).toBeInTheDocument();
  expect(where()).toBe("/objects?mock=none&query=pay+state%3A+active");
  expect(asked.filter(isOfObjects)).toHaveLength(2);
  await userEvent.click(screen.getByRole("button", { name: "Take all away" }));
  expect(await screen.findByRole("table")).toBeInTheDocument();
  expect(where()).toBe("/objects?mock=none");
  expect(bar()).toHaveValue("");
});

test("what is chosen counts at once, from the value of a cell too, and with no button to press", async () => {
  const key = { field: "object_type", op: "is", values: ["SymmetricKey"] };
  const not = { field: "owner", op: "is_not", values: ["app"] };
  const json = example("listObjects");
  serve({
    [all]: { json },
    [of([key])]: { json },
    [of([key, not])]: { json },
    [of([not])]: { json },
  });
  render(<ObjectsScreen />, { at: "/objects" });
  const press = async (name: string) => {
    const [first] = await screen.findAllByRole("button", { name });
    if (first !== undefined) await userEvent.click(first);
  };
  await press("Only Type: Symmetric key");
  expect(await screen.findByRole("button", { name: "Type: Symmetric key" })).toBeVisible();
  await press("Without Owner: app");
  expect(await screen.findByRole("button", { name: "Owner: not app" })).toBeVisible();
  expect(decodeURIComponent(where())).toBe(`/objects?filter=${JSON.stringify([key, not])}`);
  await press("Type: Symmetric key");
  await userEvent.click(screen.getByRole("menuitem", { name: "Take it away" }));
  expect(decodeURIComponent(where())).toBe(`/objects?filter=${JSON.stringify([not])}`);
  expect(await screen.findByRole("table")).toBeInTheDocument();
});

test("the address of another screen, with a value of each, is what is asked and what is said", async () => {
  const asked = serve({
    [of([
      { field: "object_type", op: "is", values: ["PrivateKey"] },
      { field: "owner", op: "is", values: ["a + b"] },
      { field: "length", op: "is", values: ["3072"] },
      { field: "key_gone", op: "is", values: ["true"] },
    ])]: { json: example("listObjects") },
  });
  render(<ObjectsScreen />, {
    at: "/objects?owner=a%20%2B%20b&object_type=PrivateKey&length=3072&key_gone=true&part=x",
  });
  await screen.findByRole("table");
  expect(asked.filter(isOfObjects)).toHaveLength(1);
  for (const name of [
    "Type: Private key",
    "Owner: a + b",
    "Length, in bits: 3072",
    "The backend no longer has its key: Yes",
  ])
    expect(screen.getByRole("button", { name })).toBeVisible();
});

test("a name that comes in the address, as from Go to, is a part of one", async () => {
  serve({
    [of([{ field: "name", op: "contains", values: ["pay"] }])]: { json: example("listObjects") },
  });
  render(<ObjectsScreen />, { at: "/objects?name=pay" });
  expect(await screen.findByRole("table")).toBeInTheDocument();
});

test("a filter with no effect is not asked for, and stays in the address", async () => {
  const asked = serve({ [all]: { json: example("listObjects") } });
  render(<ObjectsScreen />, { at: at([{ ...active, off: true }]) });
  await screen.findByRole("table");
  expect(screen.getByRole("button", { name: "State: Active (off)" })).toBeVisible();
  expect(asked.filter(isOfObjects)).toHaveLength(1);
});

test.each([
  "/objects?state=Asleep&length=-1&key_gone=false&object_type=x",
  "/objects?filter=%5B1%5D",
  "/objects?filter=%7B",
  at([{ field: "version", op: "is", values: ["1"] }]),
  at([{ field: "id", op: "constructor", values: ["1"] }]),
  at([{ field: "id", op: "is", values: [1] }]),
])("what cannot be a filter in %s is left out, and it is said", async (address) => {
  serve({ [all]: { json: example("listObjects") } });
  render(<ObjectsScreen />, { at: address });
  await screen.findByRole("table");
  expect(screen.getByText(/it is left out/)).toBeInTheDocument();
  expect(screen.queryByText(/^Filtered by/)).toBeNull();
});

test("what the server finds wrong is said at the bar", async () => {
  const filter = { field: "algorithm", op: "is", values: ["ROT13"] };
  serve({
    [of([filter])]: {
      status: 400,
      code: "bad_request",
      detail: "what is asked for cannot be",
      errors: [{ path: "filter[0].values[0]", why: "cannot be a value of that field" }],
    },
  });
  render(<ObjectsScreen />, { at: at([filter]) });
  expect(
    await screen.findByText("filter[0].values[0]: cannot be a value of that field"),
  ).toBeVisible();
  // The algorithms are those of the backend.
  await userEvent.type(bar(), "algorithm: hmac");
  expect(await screen.findByRole("option", { name: "HMAC_SHA256" })).toBeInTheDocument();
});

test("the states are offered in the order of the life of a key, each with what it means", async () => {
  serve({ [all]: { json: example("listObjects") } });
  render(<ObjectsScreen />);
  await userEvent.type(bar(), "state: ");
  const options = screen.getAllByRole("option");
  expect(options.map((it) => it.firstChild?.textContent)).toEqual([
    "Pre-Active",
    "Active",
    "Deactivated",
    "Compromised",
    "Destroyed",
    "Destroyed Compromised",
  ]);
  expect(options[0]).toHaveTextContent(/It is made and is not in use yet/);
});

// --- By itself --------------------------------------------------------------------------

const [one, two, ...others] = example("listObjects").items;
const list = (...items: unknown[]) => ({
  json: { items, next: null, found: { count: items.length, or_more: false } },
});
const again = `${all}?limit=50&refresh=true`;
/** Time goes on, and what was asked meanwhile is answered. */
const wait = (seconds: number) =>
  act(async () => {
    await vi.advanceTimersByTimeAsync(seconds * 1000);
    // What came is told in a moment more.
    await vi.advanceTimersByTimeAsync(1);
  });
const marked = () =>
  screen
    .getAllByRole("row")
    .filter((it) => it.className.includes("marked"))
    .map((it) => within(it).getByRole("link").textContent);

test("the list goes on by itself, says that nobody asked, and marks what changed", async () => {
  vi.useFakeTimers();
  let now = list(one, two);
  const asked = serve({ [all]: () => now, [again]: () => now });
  render(<ObjectsScreen />);
  await wait(0);
  await userEventless("half written");
  expect(marked()).toEqual([]);
  now = list(others[0], one, { ...two, state: "Deactivated" });
  await wait(5);
  expect(asked.filter(isOfObjects).map(({ path }) => path)).toEqual([
    "/api/v1/objects",
    "/api/v1/objects?limit=50&refresh=true",
  ]);
  expect(marked()).toHaveLength(2);
  // What somebody is writing stays, and its focus.
  expect(bar()).toHaveValue("half written");
  expect(bar()).toHaveFocus();
  await wait(3);
  expect(screen.getByText("Updated 3 seconds ago")).toBeInTheDocument();
  await wait(2);
  expect(asked.filter(isOfObjects)).toHaveLength(3);
});

/** Writes with no clock: that of `userEvent` waits for the one of the test. */
async function userEventless(text: string) {
  bar().focus();
  fireEvent.change(bar(), { target: { value: text } });
  await wait(0);
}

test("it stops when it is told, and while nobody looks at the page", async () => {
  vi.useFakeTimers();
  const asked = serve({ [all]: list(one), [again]: list(one) });
  render(<ObjectsScreen />);
  await wait(0);
  const count = () => asked.filter(isOfObjects).length;
  fireEvent.click(screen.getByRole("button", { name: "Stop updating it by itself" }));
  await wait(60);
  expect(count()).toBe(1);
  fireEvent.click(screen.getByRole("button", { name: "Update it by itself again" }));
  await wait(5);
  expect(count()).toBe(2);
  const hidden = vi.spyOn(document, "hidden", "get").mockReturnValue(true);
  fireEvent(document, new Event("visibilitychange"));
  await wait(60);
  expect(count()).toBe(2);
  // Whoever comes back does not wait.
  hidden.mockReturnValue(false);
  fireEvent(document, new Event("visibilitychange"));
  await wait(0);
  expect(count()).toBe(3);
  hidden.mockRestore();
});

test("when the server does not answer it is asked less each time, and the list stays", async () => {
  vi.useFakeTimers();
  let isAway = true;
  const asked = serve({
    [all]: list(one),
    [again]: () => (isAway ? { status: 503, code: "catalogue_unavailable" } : list(one)),
  });
  render(<ObjectsScreen />);
  await wait(0);
  const count = () => asked.filter(isOfObjects).length;
  await wait(5);
  expect(count()).toBe(2);
  expect(screen.getByText(/The server does not answer/)).toBeInTheDocument();
  expect(screen.getByRole("table")).toBeInTheDocument();
  await wait(9);
  expect(count()).toBe(2);
  await wait(1);
  expect(count()).toBe(3);
  isAway = false;
  await wait(20);
  expect(count()).toBe(4);
  expect(screen.queryByText(/The server does not answer/)).toBeNull();
  await wait(5);
  expect(count()).toBe(5);
});

test("all that is shown is asked for in one question, and with too much it is by hand", async () => {
  vi.useFakeTimers();
  const many = (from: number, count: number) =>
    Array.from({ length: count }, (_, number) => ({ ...one, id: `k${from + number}` }));
  const page = (from: number, count: number, next: string) => ({
    json: { items: many(from, count), next, found: null },
  });
  const asked = serve({
    [all]: page(0, 50, "c1"),
    [`${all}?cursor=c1`]: page(50, 50, "c2"),
    [`${all}?limit=100&refresh=true`]: page(0, 100, "c3"),
    [`${all}?cursor=c3`]: page(100, 50, "c4"),
    [`${all}?cursor=c4`]: page(150, 60, "c5"),
  });
  render(<ObjectsScreen />);
  await wait(0);
  const more = async () => {
    fireEvent.click(screen.getByRole("button", { name: "Show more" }));
    await wait(0);
  };
  await more();
  await wait(5);
  expect(asked.at(-1)?.path).toBe("/api/v1/objects?limit=100&refresh=true");
  expect(screen.getAllByRole("row")).toHaveLength(101);
  await more();
  await more();
  expect(screen.getAllByRole("row")).toHaveLength(211);
  const before = asked.length;
  await wait(60);
  expect(asked).toHaveLength(before);
  expect(screen.getByText(/With more than 200/)).toBeInTheDocument();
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
  expect(asked.filter(isOfObjects).map(({ path }) => path)).toEqual([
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

test("in Spanish the states are those of the standard too", async () => {
  language.choose("es");
  serve({ [of([active])]: { json: example("listObjects") } });
  render(<ObjectsScreen />, { at: "/objects?state=Active" });
  const table = await screen.findByRole("table", { name: "Objetos" });
  expect(within(table).getByRole("columnheader", { name: "Propietario" })).toBeInTheDocument();
  expect(within(table).getByText("Pre-Active")).toBeInTheDocument();
  expect(within(table).getAllByText("Clave simétrica").length).toBeGreaterThan(0);
  await waitFor(() => {
    expect(screen.getByText("Filtrado por Estado: Active.")).toBeInTheDocument();
  });
});

test("where there are several tenants each owner has its own, two objects may have one identifier, and it is a filter", async () => {
  const { items } = example("listObjects");
  serve({
    [all]: { json: example("listObjects") },
    [of([{ field: "tenant", op: "contains", values: ["acme"] }])]: {
      json: { ...example("listObjects"), items: items.slice(-1) },
    },
  });
  const { container } = render(<ObjectsScreen />, { at: "/objects" });
  const same = await screen.findAllByRole("link", { name: /^tapes/ });
  expect(same.map((it) => it.getAttribute("href"))).toEqual([
    "/objects/f6c1937b-2ad0-48e5-b46f-e01d85ca3b79",
    "/objects/f6c1937b-2ad0-48e5-b46f-e01d85ca3b79?tenant=acme",
  ]);
  expect(screen.getByRole("cell", { name: /^acme-payroll.*Tenant: acme$/ })).toBeInTheDocument();
  expect(screen.getAllByText("Tenant: default")).toHaveLength(8);
  await userEvent.type(bar(), "tenant: acme{Enter}");
  expect(where()).toBe("/objects?query=tenant%3A+acme");
  expect(await screen.findByRole("table")).toBeInTheDocument();
  await expectAccessible(container);
});

test("in a server with one tenant no word of it is there", async () => {
  const items = example("listObjects").items.filter(({ tenant }) => tenant === "default");
  serve({ [all]: { json: { ...example("listObjects"), items } } });
  render(<ObjectsScreen />, { at: "/objects" });
  await screen.findByRole("table");
  expect(screen.queryByText(/tenant/i)).toBeNull();
});
