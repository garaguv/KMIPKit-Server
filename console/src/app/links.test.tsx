import { expect, test } from "vitest";
import { createMemoryRouter } from "react-router";

import {
  act,
  example,
  exampleKmip,
  fireEvent,
  renderAlone,
  type Said,
  screen,
  serveExamples,
  session,
  userEvent,
  waitFor,
  within,
} from "#test";

import { kmipPayload, kmipReply } from "#lib/kmip";

import { App } from "./App";
import { routes } from "./routes";
import { screens } from "./screens";

/*
 * From one screen to another. Each screen has its tests in its folder, and says there which address it sends to: here
 * the two are together, and what is looked at is that who arrives sees what was meant.
 */

const all = { json: { ...session, may: ["look", "change", "kmip"] } };

/** The console, whole, at an address. Everybody may do everything in it, and each call has its example. */
function open(at: string, answers: Record<string, Said> = {}) {
  const router = createMemoryRouter(routes, { initialEntries: [at] });
  const asked = serveExamples({ "GET /api/v1/session": all, ...answers });
  renderAlone(<App router={router} />);
  return {
    router,
    /** The address where the page is. */
    where: () => router.state.location.pathname + router.state.location.search,
    /** What was asked of the server for a path, whatever its query. */
    askedOf: (path: string) =>
      asked.map((it) => it.path).filter((it) => it.split("?")[0] === `/api/v1${path}`),
  };
}

/** Presses the link of the screen that goes to an address. */
const follow = async (address: string) => {
  const link = await waitFor(() => {
    const links = screen.getAllByRole<HTMLAnchorElement>("link");
    const found = links.find((it) => it.getAttribute("href") === address);
    if (found === undefined)
      throw new Error(
        `No link goes to ${address}: ${links.map((it) => it.getAttribute("href")).join(" ")}`,
      );
    return found;
  });
  await userEvent.click(link);
};
const heading = (name: string) => screen.findByRole("heading", { level: 1, name });
const selected = async (name: string) => {
  expect(await screen.findByRole("tab", { name })).toHaveAttribute("aria-selected", "true");
};
const main = () => within(screen.getByRole("main"));

/** What the list of the objects is asked for with a filter. */
const ofObjects = (filter: object) =>
  `/api/v1/objects?filter=${encodeURIComponent(JSON.stringify([filter]))}`;

/** A key that encrypts, of a client whose name has what an address writes in another way. */
const client = "app & sons";
const id = "6f0c3a52-9d1e-4c7b-8a25-0be3f1d4c960";
const answers: Record<string, Said> = {
  "GET /api/v1/clients/app%20%26%20sons": { json: { ...example("getClient"), name: client } },
  [`GET /api/v1/objects/${id}`]: {
    json: {
      ...example("getObject"),
      id,
      object_type: "SymmetricKey",
      state: "Active",
      owner: client,
      names: ["payroll 2026"],
      attributes: [{ tag: "CryptographicUsageMask", type: "Integer", value: "Encrypt|Decrypt" }],
    },
  },
};

test("from a client to its objects", async () => {
  const { askedOf } = open("/clients/app%20%26%20sons", answers);
  await follow("/objects?owner=app%20%26%20sons");
  await heading("Objects");
  expect(main().getByRole("button", { name: `Owner: ${client}` })).toBeVisible();
  expect(askedOf("/objects")).toEqual([ofObjects({ field: "owner", op: "is", values: [client] })]);
});

test("from a client to what it did", async () => {
  const { askedOf } = open("/clients/app%20%26%20sons", answers);
  await follow("/audit?client=app%20%26%20sons");
  await heading("Audit trail");
  await selected("Lines");
  expect(main().getByRole("combobox", { name: "Client" })).toHaveValue(client);
  expect(askedOf("/audit")).toEqual(["/api/v1/audit?client=app%20%26%20sons"]);
});

test("from a client to its permissions in the configuration", async () => {
  const configuration = example("getConfiguration");
  const { clients } = configuration.configuration as { clients: { name: string }[] };
  const { name = "" } = clients[1] ?? {};
  open(`/clients/${name}`, {
    [`GET /api/v1/clients/${name}`]: { json: { ...example("getClient"), name } },
  });
  await follow(`/configuration?setting=clients%5B%5D.operations&name=${name}`);
  await heading("Configuration");
  await waitFor(() => {
    expect(document.activeElement?.closest("[data-path]")).toHaveAttribute(
      "data-path",
      "clients[1].operations",
    );
  });
});

test("from the overview to the objects whose key is gone", async () => {
  const { askedOf } = open("/");
  await follow("/objects?key_gone=true");
  await heading("Objects");
  expect(
    main().getByRole("button", { name: "The backend no longer has its key: Yes" }),
  ).toBeVisible();
  expect(askedOf("/objects")).toEqual([
    ofObjects({ field: "key_gone", op: "is", values: ["true"] }),
  ]);
});

test("from the overview to what is under way: the audit chain, and an adoption", async () => {
  const under_way = ["adoption", "audit_verification"];
  const { askedOf, router } = open("/", {
    "GET /api/v1/status": { json: { ...example("getStatus"), under_way } },
  });
  await follow("/audit?view=chain");
  await heading("Audit trail");
  await selected("The chain");
  // What the other part shows would leave a line for nothing.
  expect(askedOf("/audit/chain")).toHaveLength(1);
  expect(askedOf("/audit")).toEqual([]);
  await act(() => router.navigate("/"));
  await follow("/comparison?view=adoption");
  await heading("Comparison");
  await selected("Keys to adopt");
  expect(askedOf("/adoption")).toHaveLength(1);
  expect(askedOf("/comparison/run")).toEqual([]);
});

test("from an object to its lines of the audit trail", async () => {
  const { askedOf } = open(`/objects/${id}?part=trail`, answers);
  await follow(`/audit?object=${id}`);
  await heading("Audit trail");
  expect(main().getByRole("textbox", { name: "Object" })).toHaveValue(id);
  expect(askedOf("/audit").at(-1)).toBe(`/api/v1/audit?object=${id}`);
});

test("from an object to the screen where its key is used, which has it chosen", async () => {
  // Asked as the client that owns it: of the key of another there is no way to use it.
  const { where } = open(`/objects/${id}`, {
    ...answers,
    "GET /api/v1/kmip": { json: { ...example("getKmip"), client } },
  });
  await userEvent.click(await screen.findByRole("button", { name: "Actions" }));
  await userEvent.click(screen.getByRole("menuitem", { name: "Encrypt" }));
  expect(where()).toBe(`/kmip/use/Encrypt?object=${id}`);
  await heading("Encrypt");
  expect(await screen.findByRole("radio", { name: "payroll 2026" })).toBeChecked();
});

test("from an object to the client that owns it", async () => {
  open(`/objects/${id}`, answers);
  await follow("/clients/app%20%26%20sons");
  await heading(client);
});

test("from the audit trail to an object", async () => {
  const lines = example("listAuditLines");
  const [line] = lines.items;
  open("/audit", {
    ...answers,
    "GET /api/v1/audit": { json: { ...lines, items: [{ ...line, object: id }], next: null } },
  });
  await userEvent.click(await screen.findByText(line?.operation ?? ""));
  await follow(`/objects/${id}`);
  await heading("payroll 2026");
});

test("from what KMIP finds to an object", async () => {
  const located = kmipPayload(
    example("describeKmip"),
    "Locate",
    kmipReply(exampleKmip("Locate"))?.payload ?? [],
  );
  const [found = ""] = (located.UniqueIdentifier ?? []) as readonly string[];
  open("/kmip/find", {
    "POST /api/v1/kmip": { json: exampleKmip("Locate") },
    [`GET /api/v1/objects/${found}`]: answers[`GET /api/v1/objects/${id}`] ?? { status: 404 },
  });
  await userEvent.click(await screen.findByRole("button", { name: "Find" }));
  await follow(`/objects/${found}`);
  await heading("payroll 2026");
});

test("from the backend to a setting", async () => {
  open("/backend");
  await follow("/configuration?setting=listen.minimum_tls_version");
  await heading("Configuration");
  await waitFor(() => {
    expect(document.activeElement?.closest("[data-path]")).toHaveAttribute(
      "data-path",
      "listen.minimum_tls_version",
    );
  });
});

/** Waits until everything that was asked for is on the screen. */
const isHere = () =>
  waitFor(() => {
    expect(main().queryAllByText(/^Loading/)).toEqual([]);
  });

/** Every place of the console that one may be in, with what is open in it. */
const places = [
  ...screens.flatMap(({ to, inner = [] }) => [to, ...inner.map(({ path }) => path)]),
  "/audit?view=chain",
  "/clients?part=denied",
  "/clients/:name?part=users",
  "/clients/:name?part=connections",
  "/comparison?view=adoption",
  "/objects/:id?part=links",
  "/objects/:id?part=trail",
].map((it) =>
  it
    .replace(":id", id)
    .replace(":name", "app")
    .replace("use/:operation", "use/Encrypt")
    .replace(":operation", "Query"),
);

test("every link of every screen arrives at a screen, and at a setting that there is", async () => {
  const { router } = open("/");
  await heading("Overview");
  const links = new Map<string, string>();
  for (const place of places) {
    await act(() => router.navigate(place));
    await isHere();
    for (const opener of document.querySelectorAll<HTMLElement>("main summary"))
      fireEvent.click(opener);
    for (const link of document.querySelectorAll("main a[href]"))
      links.set(link.getAttribute("href") ?? "", place);
  }
  expect(links.size).toBeGreaterThan(40);
  for (const [link, from] of links) {
    await act(() => router.navigate(link));
    expect(
      await screen.findByRole("heading", { level: 1 }),
      `${from} → ${link}`,
    ).not.toHaveTextContent("Not found");
    if (!link.startsWith("/configuration")) continue;
    await isHere();
    expect(
      screen.queryByText(/^There is no .* in this configuration$/),
      `${from} → ${link}`,
    ).toBeNull();
  }
}, 60_000);
