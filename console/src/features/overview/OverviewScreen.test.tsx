import { expect, test, vi } from "vitest";

import type { Schemas } from "#api";
import type { Sentence } from "#lib/sentence";
import { language } from "#i18n";
import {
  example,
  expectAccessible,
  pass,
  render,
  type Said,
  screen,
  serve,
  userEvent,
  within,
} from "#test";

import { OverviewScreen } from "./OverviewScreen";

type Status = Schemas["Status"];

const said = (text: string) => text as Sentence;
const status = example("getStatus");
const well: Status = { ...status, degraded: [] };
const compared = status.comparison.last;
if (compared === null) throw new Error("The example has a comparison.");
const { found } = compared;

const summary = example("getSummary");
const infrastructure = example("getInfrastructure");

function open(
  now: Said,
  { use = summary, machine = infrastructure }: { use?: object; machine?: object } = {},
) {
  const asked = serve({
    "GET /api/v1/status": now,
    "GET /api/v1/server": { json: { ...example("getServer"), in_lab: true } },
    "GET /api/v1/summary": { json: use },
    "GET /api/v1/infrastructure": { json: machine },
  });
  return { asked, ...render(<OverviewScreen />) };
}

const texts = (role: string, options = {}) =>
  screen.getAllByRole(role, options).map((it) => it.textContent);

test("whether it serves is said first, and then what is wrong, each with why it is so and where it is mended", async () => {
  const { container } = open({ json: status });
  expect(await screen.findByText("Available, with warnings")).toBeInTheDocument();
  expect(screen.getByText("The configuration file could not be read again")).toBeInTheDocument();
  const why = screen.getByText(/^the configuration was not read again: .*name: is missing$/);
  expect(why).toHaveAttribute("lang", "en");
  expect(screen.getByRole("link", { name: "See the configuration" })).toHaveAttribute(
    "href",
    "/configuration",
  );
  expect(screen.getByText("The backend lacks keys, or has them different")).toBeInTheDocument();
  expect(screen.getByRole("link", { name: "See the objects whose key is gone" })).toHaveAttribute(
    "href",
    "/objects?key_gone=true",
  );
  // The worst first: a key that is gone before a file that was not read.
  const [keys, file] = screen.getAllByText(/^The (backend lacks keys|configuration file)/);
  expect(keys).toHaveTextContent("The backend lacks keys");
  expect(file).toHaveTextContent("The configuration file");
  expect(screen.getByText(/^Of 1,200 objects with a key: 1 gone, 0 different/)).toBeInTheDocument();
  await screen.findByRole("table", { name: "What listens and what the server uses" });
  await expectAccessible(container);
});

test("when all is well it takes a line, and nothing is said to be wrong", async () => {
  const last = { ...compared, found: { ...found, gone: 0 } };
  open({ json: { ...well, comparison: { ...well.comparison, last } } });
  expect(await screen.findByText("Available")).toBeInTheDocument();
  expect(screen.getByText(/nothing is wrong/)).toBeInTheDocument();
  expect(await screen.findByText("Working")).toBeInTheDocument();
  expect(
    screen.getByText("The catalogue and the backend agree: 1,200 objects with a key."),
  ).toBeInTheDocument();
  expect(texts("heading", { level: 2 })).toEqual([
    "KMIP",
    "Infrastructure",
    "Services",
    "Under way, and the last things",
  ]);
});

test("a server that cannot serve says why before what else is wrong", async () => {
  open({
    json: {
      ...status,
      can_serve: false,
      cannot_serve: [
        { code: "catalogue", text: said("the catalogue: connection refused") },
        { code: "restored", text: said("the catalogue was restored from a copy") },
        { code: "audit", text: said("the audit trail waits in the catalogue: no space left") },
      ],
      degraded: [{ code: "backend", text: said("the backend: not used yet") }],
      backend: { state: "settling", why: said("not used yet") },
      restored: { why: said("the timeline changed"), compared: false },
    },
  });
  await screen.findByText("Unavailable");
  expect(texts("heading", { level: 2 })[0]).toBe("What is wrong besides");
  // PostgreSQL is mended outside of the console.
  expect(screen.getByText(/^It is mended outside of the console: PostgreSQL/)).toBeInTheDocument();
  expect(
    screen.getByText("Before it is accepted, a comparison has to get to its end."),
  ).toBeInTheDocument();
  const goes = (name: string) => screen.getByRole("link", { name }).getAttribute("href");
  expect(goes("Compare it and accept it")).toBe("/comparison");
  expect(goes("See the audit trail")).toBe("/audit?view=chain");
  expect(goes("See what was left half done")).toBe("/journal");
});

test("a restored catalogue that was compared can be accepted", async () => {
  open({
    json: {
      ...well,
      can_serve: false,
      cannot_serve: [{ code: "restored", text: said("the catalogue was restored from a copy") }],
      restored: { why: said("the timeline changed"), compared: true },
    },
  });
  expect(await screen.findByText("It was compared, and can be accepted.")).toBeInTheDocument();
});

test("a reason that the page does not know is said by the server, once, and goes nowhere", async () => {
  open({ json: { ...well, degraded: [{ code: "clock", text: said("the clocks disagree") }] } });
  expect(await screen.findByText("the clocks disagree")).toBeInTheDocument();
  const [first] = screen.getAllByRole("link").map((it) => it.getAttribute("href"));
  expect(first).toBe("/metrics");
});

test("what is under way goes to where one sees it", async () => {
  open({
    json: {
      ...well,
      under_way: ["audit_verification", "adoption"],
      comparison: { every_seconds: 60, last: null, failed: null },
    },
  });
  expect(await screen.findByRole("link", { name: "The check of the audit chain" })).toHaveAttribute(
    "href",
    "/audit?view=chain",
  );
  expect(screen.getByRole("link", { name: "The adoption of keys of the backend" })).toHaveAttribute(
    "href",
    "/comparison?view=adoption",
  );
  expect(screen.queryByText("The last comparison with the backend")).toBeNull();
});

test("in Spanish, and what the server says stays as it says it", async () => {
  language.choose("es");
  open({ json: status });
  expect(
    await screen.findByText("El servidor da servicio, y hay 2 cosas que mirar."),
  ).toBeInTheDocument();
  expect(
    screen.getByText("El fichero de configuración no se ha podido volver a leer"),
  ).toBeInTheDocument();
  expect(screen.getByText(/^the configuration was not read again/)).toHaveAttribute("lang", "en");
  expect(
    screen.getByText(/^De 1200 objetos con clave: 1 perdida, 0 distintas y/),
  ).toBeInTheDocument();
  expect(screen.getByRole("link", { name: "Ver la configuración" })).toBeInTheDocument();
});

test("when it stops answering nobody says that it serves: only what it was, and when", async () => {
  vi.useFakeTimers();
  let now: Said = { json: status };
  serve({
    "GET /api/v1/status": () => now,
    "GET /api/v1/summary": { json: summary },
    "GET /api/v1/infrastructure": { json: infrastructure },
  });
  render(<OverviewScreen />);
  await pass(1);
  expect(screen.getByText("Available, with warnings")).toBeInTheDocument();
  now = { status: 503, code: "catalogue_unavailable" };
  await pass(16);
  expect(screen.queryByText(/^Available/)).toBeNull();
  expect(screen.getByText("Unreachable: the server does not answer")).toBeInTheDocument();
  expect(
    screen.getByText(/^The last time that it answered it was serving, with 2 things to look at:/),
  ).toHaveTextContent(/2026/);
  expect(screen.getByRole("heading", { name: "What was wrong then" })).toBeInTheDocument();
  vi.useRealTimers();
});

test("while it comes it says so, and each part fails by itself", async () => {
  let now: Said = { status: 500, code: "internal", detail: "it failed" };
  serve({
    "GET /api/v1/status": () => now,
    "GET /api/v1/summary": { status: 429, code: "too_many_requests" },
    "GET /api/v1/infrastructure": {
      status: 503,
      code: "catalogue_unavailable",
      detail: "no route",
    },
  });
  render(<OverviewScreen />);
  expect(screen.getAllByRole("status").map((it) => it.textContent)).toEqual([
    "Loading how the server is",
    "Loading how much the server is used",
    "Loading what the server runs on",
  ]);
  await screen.findByText("Could not load what the server runs on");
  await screen.findByText("Could not load how much the server is used");
  const [first, , third] = await screen.findAllByRole("alert");
  expect(first).toHaveTextContent("The server failed, and its log says why.");
  expect(third).toHaveTextContent("The catalogue of the server does not answer.");
  now = { json: well };
  const [again] = screen.getAllByRole("button", { name: "Try again" });
  if (again === undefined) throw new Error("There is no button.");
  await userEvent.click(again);
  expect(await screen.findByText("Available")).toBeInTheDocument();
});

const cells = (row: HTMLElement) =>
  within(row)
    .getAllByRole("cell")
    .map((it) => it.textContent);

test("how much it is used now, how it goes and what there is, with a way to the objects", async () => {
  open({ json: well });
  await screen.findByRole("table", { name: "Requests by operation" });
  expect(texts("definition").slice(0, 8)).toEqual([
    "18.4",
    "Peak: 61",
    "< 1%",
    expect.stringMatching(/^\d+ of [\d,]+ requests$/),
    "≤ 10 ms",
    expect.stringMatching(/^On average: /),
    "9",
    "of 256 at most",
  ]);
  expect(screen.getByText("In the last hour, in the node 5f3a91c2.")).toBeInTheDocument();
  expect(screen.getByRole("figure")).toHaveTextContent(/^Requests per second, on average/);
  const get = screen.getByRole("row", { name: /^Get / });
  expect(cells(get).slice(2)).toEqual(["2.1 ms", "≤ 5 ms"]);
  const byState = within(screen.getByRole("list", { name: "By state" }));
  expect(byState.getAllByRole("listitem")[1]).toHaveTextContent("Active1,065");
  expect(screen.getByRole("link", { name: "Private keys" })).toHaveAttribute(
    "href",
    "/objects?object_type=PrivateKey",
  );
  expect(screen.getByText(/^Permission Denied: /)).toBeInTheDocument();
});

test("the line is of all the operations, or of the one that is chosen", async () => {
  open({ json: well });
  const now = () => screen.getByRole("figure").textContent;
  const all = (await screen.findByRole("figure")).textContent;
  await userEvent.selectOptions(screen.getByLabelText("Of the operation"), "Create");
  expect(now()).not.toBe(all);
});

test("a server that has just started and nobody asks for anything has no number made up", async () => {
  const none = { count: 0, failed: 0, mean_seconds: null, p95_seconds: null };
  const use = {
    ...summary,
    objects: null,
    requests: {
      per_second: { now: 0, most: 0 },
      seconds: 4,
      all: none,
      failures: [],
      operations: [],
      minutes: [{ at: summary.at, seconds: 4, count: 0, failed: 0, operations: {} }],
    },
  };
  const unknown = {
    ...infrastructure,
    processor: { within: "machine", cores: null, used: null, used_by_server: null, load: null },
    memory: { within: "machine", total_bytes: null, used_bytes: null, server_bytes: null },
    disks: [],
    files: { open: null, most: null },
    postgresql: null,
  };
  open({ json: well }, { use, machine: unknown });
  expect(await screen.findByText(/^They have not been counted yet/)).toBeInTheDocument();
  expect(screen.getByText("Nobody has asked for anything in this time.")).toBeInTheDocument();
  expect(screen.getByText("The line begins with the second minute")).toBeInTheDocument();
  expect(screen.getByText("In 4 seconds, since the node 5f3a91c2 started.")).toBeInTheDocument();
  expect(screen.queryByText("Why they were refused or failed")).toBeNull();
  expect(await screen.findAllByText("Not known here")).toHaveLength(4);
  expect(screen.getByText("It does not answer")).toBeInTheDocument();
});

test("what is nearly full is a warning, and a limit of the system is said", async () => {
  const { container } = open(
    { json: well },
    {
      machine: {
        ...infrastructure,
        memory: { within: "limit", total_bytes: 100, used_bytes: 95, server_bytes: 90 },
      },
    },
  );
  expect(await screen.findByText("What this server may use")).toBeInTheDocument();
  const memory = screen.getByText("95 bytes of 100 bytes");
  expect(within(memory).getByRole("img", { name: "Nearly full" })).toBeInTheDocument();
  // The disk of the audit trail, which is at 87 %.
  const disk = screen.getByText("12.5 GB free");
  expect(within(disk).getByRole("img", { name: "Filling up" })).toBeInTheDocument();
  await expectAccessible(container);
});

test("each service says how it is, and what is off how it is turned on", async () => {
  open({ json: well });
  const table = within(
    await screen.findByRole("table", { name: "What listens and what the server uses" }),
  );
  const row = (name: RegExp) => cells(table.getByRole("row", { name }));
  expect(row(/^KMIP over TLS/)).toEqual([
    "Active",
    "0.0.0.0:5696",
    "KMIP in TTLV, TLS 1.2 and 1.3",
    "9 of 256",
  ]);
  expect(row(/^KMIP over HTTPS/)[3]).toBe("With KMIP over TLS");
  expect(row(/^Metrics/).slice(2)).toEqual(["HTTP, without TLS", "Not counted"]);
  expect(row(/^Status socket/)).toEqual(["Off", "Turn it on in the configuration", "—", "—"]);
  expect(table.getByRole("link", { name: "Turn it on in the configuration" })).toHaveAttribute(
    "href",
    "/configuration?setting=status_socket",
  );
  expect(row(/^Plugin/)[1]).toBe("Inside of the server");
});

test("what the server is comes when somebody opens it, and is not asked before", async () => {
  const { asked } = open({ json: well });
  await screen.findByRole("table", { name: "What listens and what the server uses" });
  expect(asked.some(({ path }) => path === "/api/v1/server")).toBe(false);
  await userEvent.click(screen.getByText("More about this server"));
  expect(await screen.findByText("It is a laboratory")).toBeInTheDocument();
  expect(screen.getByText(/^It is built on /)).toHaveAttribute("lang", "en");
});

test("the numbers come again by themselves", async () => {
  vi.useFakeTimers();
  const { asked } = open({ json: well });
  await pass(1);
  await pass(10);
  const times = (path: string) => asked.filter((it) => it.path === path).length;
  expect([times("/api/v1/summary"), times("/api/v1/infrastructure")]).toEqual([2, 2]);
  vi.useRealTimers();
});
