import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";

import {
  example,
  expectAccessible,
  fireEvent,
  pass,
  render,
  type Said,
  screen,
  serve,
  userEvent,
  waitFor,
  within,
} from "#test";

import { language } from "#i18n";

import { ComparisonScreen } from "./ComparisonScreen";

const status = example("getStatus");
const plugin = example("getPlugin");
const adoption = example("getAdoption");
const never: Said = {
  json: { ...adoption, state: "never", by: null, asked: null, done: null, lines: [] },
};

/** The part of the adoption, before a backend that lists its keys and keeps no states. */
function draw({
  as = ["look", "change"],
  can = {},
  ...given
}: {
  as?: ("look" | "change")[];
  can?: Partial<typeof plugin.capabilities>;
  status?: Partial<typeof status>;
  adoption?: Said;
  begin?: Said;
} = {}) {
  const server = {
    status: { ...status, ...given.status },
    adoption: given.adoption ?? { json: adoption },
  };
  const capabilities = { ...plugin.capabilities, listing: "Full", keeps: [], ...can };
  const all = serve({
    "GET /api/v1/status": () => ({ json: server.status }),
    "GET /api/v1/plugin": { json: { ...plugin, capabilities } },
    "GET /api/v1/clients": { json: example("listClients") },
    "GET /api/v1/adoption": () => server.adoption,
    "POST /api/v1/adoption": given.begin ?? { json: example("adoptKeys") },
    "DELETE /api/v1/adoption": { json: example("stopAdoption") },
  });
  const view = render(<ComparisonScreen />, {
    at: "/comparison?view=adoption",
    as: { may: as },
  });
  const sent = () => all.filter(({ method }) => method === "POST").map(({ body }) => body);
  return { server, all, sent, ...view };
}
const tryIt = () => screen.findByRole("button", { name: "See what it would do" });

test("it is tried first, with the owner, the state and the keys that were said", async () => {
  const { sent, container } = draw({ adoption: never });
  const button = await tryIt();
  // The browser does not send it: nothing is chosen by itself.
  await userEvent.click(button);
  expect(sent()).toEqual([]);

  await userEvent.selectOptions(screen.getByRole("combobox"), "app");
  await userEvent.click(screen.getByRole("radio", { name: "Active" }));
  await userEvent.click(screen.getByRole("radio", { name: "Only these" }));
  // The button says what is missing: with no key it would be every one.
  await userEvent.click(button);
  expect(sent()).toEqual([]);
  await userEvent.click(screen.getByRole("button", { name: "Remove: Keys, 1" }));
  await userEvent.click(button);
  expect(screen.getByRole("alert")).toBeInTheDocument();
  expect(sent()).toEqual([]);
  await userEvent.click(screen.getByRole("button", { name: "Add a key" }));
  expect(screen.queryByText(/^Add a key first/)).toBeNull();
  await userEvent.type(screen.getByRole("textbox", { name: "Keys, 1" }), "CKA_ID 0a1b");
  await expectAccessible(container);
  await userEvent.click(button);
  const asked = { owner: "app", state: "Active", keys: ["CKA_ID 0a1b"], apply: false };
  expect(sent()).toEqual([asked]);
});

test("what was chosen stays while one goes to the differences for another key", async () => {
  serve({
    "GET /api/v1/status": { json: status },
    "GET /api/v1/plugin": {
      json: { ...plugin, capabilities: { ...plugin.capabilities, listing: "Full", keeps: [] } },
    },
    "GET /api/v1/clients": { json: example("listClients") },
    "GET /api/v1/adoption": never,
    "GET /api/v1/comparison/run": { json: example("getComparisonRun") },
  });
  render(<ComparisonScreen />, {
    at: "/comparison?view=adoption",
    as: { may: ["look", "change"] },
  });
  await userEvent.selectOptions(await screen.findByRole("combobox"), "app");
  await userEvent.click(screen.getByRole("radio", { name: "Active" }));
  await userEvent.click(screen.getByRole("tab", { name: "Comparison" }));
  await userEvent.click(await screen.findByRole("button", { name: /^Adopt/ }));
  expect(await screen.findByRole("textbox", { name: "Keys, 1" })).toHaveValue("CKA_ID 0a1b");
  expect(screen.getByRole("combobox")).toHaveValue("app");
  expect(screen.getByRole("radio", { name: "Active" })).toBeChecked();
  expect(screen.getByRole("radio", { name: "Only these" })).toBeChecked();
});

test("a backend that keeps the state of its keys is not told one, and every key is said in so many words", async () => {
  const { sent } = draw({ can: { keeps: ["State"] }, adoption: never });
  const button = await tryIt();
  expect(screen.queryByRole("radio", { name: "Active" })).toBeNull();
  await userEvent.selectOptions(screen.getByRole("combobox"), "app");
  expect(screen.getByText(/^Those of other programs too/)).toBeInTheDocument();
  await userEvent.click(screen.getByRole("radio", { name: /^Every key of the backend/ }));
  await userEvent.click(button);
  expect(sent()).toEqual([{ owner: "app", state: null, keys: [], apply: false }]);
});

test("a refusal says why, in the words of the server too", async () => {
  const detail = "the backend keeps the state of its keys";
  draw({ adoption: never, begin: { status: 422, code: "adoption_refused", detail } });
  const button = await tryIt();
  await userEvent.selectOptions(screen.getByRole("combobox"), "app");
  await userEvent.click(screen.getByRole("radio", { name: "Active" }));
  await userEvent.click(screen.getByRole("radio", { name: /^Every key of the backend/ }));
  await userEvent.click(button);
  const alert = await screen.findByRole("alert");
  expect(alert).toHaveTextContent("The keys cannot be taken like that.");
  expect(within(alert).getByText(detail)).toHaveAttribute("lang", "en");
});

test("what it would do is said key by key, and is done as it was tried once the owner is typed", async () => {
  const { sent, container } = draw();
  expect(await screen.findByText("2 keys would be adopted")).toBeInTheDocument();
  expect(screen.getByText("Nothing was changed.")).toBeInTheDocument();
  expect(screen.getByText(/^left out: the key "CKA_ID 0a1d"/)).toHaveAttribute("lang", "en");
  await expectAccessible(container);

  await userEvent.click(await screen.findByRole("button", { name: "Adopt these keys" }));
  const dialog = within(screen.getByRole("dialog", { name: "Adopt these keys for app?" }));
  expect(dialog.getByText(/^2 keys will be objects of app/)).toHaveTextContent("can destroy them");
  expect(dialog.getByText(/those of other programs too/)).toBeInTheDocument();
  const yes = dialog.getByRole("button", { name: "Adopt these keys" });
  expect(yes).toBeDisabled();
  await userEvent.type(dialog.getByRole("textbox"), "app");
  await userEvent.click(yes);
  expect(sent()).toEqual([{ owner: "app", state: "Active", keys: [], apply: true }]);
  expect(screen.queryByRole("dialog")).toBeNull();
});

test("what was done says where the objects are", async () => {
  const asked = { owner: "app 1", state: "Active", keys: ["a"], apply: true };
  draw({ adoption: { json: { ...adoption, asked, lines_left_out: 3 } } });
  expect(await screen.findByText("2 keys adopted, for app 1")).toBeInTheDocument();
  expect(screen.getByRole("link", { name: "The objects of that client" })).toHaveAttribute(
    "href",
    "/objects?owner=app%201",
  );
  expect(screen.getByText("1 key, chosen one by one")).toBeInTheDocument();
  expect(screen.getByText("Began").parentElement).toHaveTextContent(/2026/);
  expect(screen.getByText(/^3 more are not here/)).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Adopt these keys" })).toBeNull();
});

test("one that did not end says what is done of it", async () => {
  const asked = { ...adoption.asked, apply: true };
  draw({ adoption: { json: { ...adoption, state: "failed", done: null, asked } } });
  const alert = await screen.findByRole("alert");
  expect(alert).toHaveTextContent("It did not get to its end");
  expect(alert).toHaveTextContent("What has its line as adopted is done");
});

test("with none to adopt it is not offered", async () => {
  draw({ adoption: { json: { ...adoption, done: { ...adoption.done, adopted: 0 } } } });
  expect(await screen.findByText("0 keys would be adopted")).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Adopt these keys" })).toBeNull();
});

test("a backend that does not list its keys has nothing to adopt, and the clients are not asked for", async () => {
  const { all } = draw({ can: { listing: "No" }, adoption: never });
  expect(await screen.findByText(/there is nothing to adopt$/)).toBeInTheDocument();
  expect(await screen.findByText(/^Nobody has asked for one here/)).toBeInTheDocument();
  expect(all.map(({ path }) => path)).not.toContain("/api/v1/clients");
});

test("what was tried is not offered while the backend does not list its keys, and it says why", async () => {
  draw({ can: { listing: "No" } });
  expect(await screen.findByText("2 keys would be adopted")).toBeInTheDocument();
  expect(await screen.findByText(/so these cannot be adopted\.$/)).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Adopt these keys" })).toBeNull();
});

test("nothing is adopted in a catalogue that waits to be accepted", async () => {
  const restored = { why: "another table" as NonNullable<typeof adoption.why>, compared: true };
  draw({ status: { restored } });
  // In the place of the form, and where the last one is offered to be done.
  await waitFor(() => {
    expect(screen.getAllByText(/^Nothing is adopted until/)).toHaveLength(2);
  });
  expect(screen.queryByRole("button", { name: "Adopt these keys" })).toBeNull();
  expect(screen.queryByRole("button", { name: "See what it would do" })).toBeNull();
});

test("while a comparison is under way none can begin", async () => {
  draw({ status: { under_way: ["comparison"] } });
  expect(await tryIt()).toBeDisabled();
  expect(
    screen.getByText(/^The comparison of the catalogue with the backend is under way/),
  ).toBeInTheDocument();
});

test("who may only look sees how the last one went, and nothing to do", async () => {
  const { all } = draw({ as: ["look"] });
  expect(await screen.findByText("2 keys would be adopted")).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Adopt these keys" })).toBeNull();
  expect(screen.queryByRole("button", { name: "See what it would do" })).toBeNull();
  expect(all.map(({ path }) => path)).not.toContain("/api/v1/clients");
});

test("in Spanish", async () => {
  language.choose("es");
  draw();
  expect(await screen.findByText("2 claves se incorporarían")).toBeInTheDocument();
  await userEvent.click(await screen.findByRole("button", { name: "Incorporar estas claves" }));
  expect(screen.getByText(/^2 claves serán objetos de app/)).toBeInTheDocument();
});

describe("with a clock", () => {
  beforeEach(() => {
    vi.useFakeTimers();
  });
  afterEach(() => {
    vi.useRealTimers();
  });

  test("one that is under way says what stopping it leaves, and how it went when the status says that it ended", async () => {
    const asked = { ...example("adoptKeys").asked, apply: true };
    const going = { ...example("adoptKeys"), asked, lines: adoption.lines };
    const { server, all } = draw({
      status: { under_way: ["adoption"] },
      adoption: { json: going },
    });
    await pass(1);
    expect(screen.getByRole("progressbar", { name: "Adopting keys" })).toBeInTheDocument();
    expect(screen.getByText(/^3 keys looked at when it was last asked/)).toBeInTheDocument();
    expect(screen.getByText(/what was adopted by then stays adopted/)).toBeInTheDocument();
    server.status = status;
    server.adoption = { json: { ...adoption, asked } };
    fireEvent.click(screen.getByRole("button", { name: "Stop" }));
    await pass(30);
    expect(all.some(({ method }) => method === "DELETE")).toBe(true);
    expect(screen.queryByRole("progressbar")).toBeNull();
  });
});

test("where there are several tenants each client that may own the keys says its own", async () => {
  draw({ adoption: never });
  await tryIt();
  expect(screen.getByRole("option", { name: "acme-payroll, of the tenant acme" })).toHaveValue(
    "acme-payroll",
  );
});
