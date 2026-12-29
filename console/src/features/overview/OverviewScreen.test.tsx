import { afterEach, describe, expect, test, vi } from "vitest";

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

const metrics = example("getMetrics");

function open(now: Said, numbers: Said = { json: metrics }) {
  const asked = serve({
    "GET /api/v1/status": now,
    "GET /api/v1/server": { json: example("getServer") },
    "GET /api/v1/metrics": numbers,
  });
  return { asked, ...render(<OverviewScreen />) };
}

const texts = (role: string, options = {}) =>
  screen.getAllByRole(role, options).map((it) => it.textContent);

test("whether it serves is said first, and then what is wrong, each with why it is so and where it is mended", async () => {
  const { container } = open({ json: status });
  expect(
    await screen.findByText("The server is serving, with 2 things to look at"),
  ).toBeInTheDocument();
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
  // What it is, which comes apart.
  expect(await screen.findByText("127.0.0.1:9464")).toBeInTheDocument();
  expect(screen.getByText(/^It is built on /)).toHaveAttribute("lang", "en");
  await expectAccessible(container);
});

test("when all is well it takes a line, and nothing is said to be wrong", async () => {
  const last = { ...compared, found: { ...found, gone: 0 } };
  open({ json: { ...well, comparison: { ...well.comparison, last } } });
  expect(await screen.findByText("The server is serving")).toBeInTheDocument();
  expect(screen.getByText(/^Nothing is wrong/)).toBeInTheDocument();
  expect(screen.queryByRole("img", { name: "Warning" })).toBeNull();
  expect(screen.getByText("Working")).toBeInTheDocument();
  expect(
    screen.getByText("The catalogue and the backend agree: 1,200 objects with a key."),
  ).toBeInTheDocument();
  expect(texts("heading", { level: 2 })).toEqual([
    "How much it is used",
    "Right now",
    "The server",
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
  await screen.findByText("The server is not serving");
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
  await screen.findByText("Requests since it started");
  expect(screen.getAllByRole("link").map((it) => it.getAttribute("href"))).toEqual([
    "/metrics",
    "/journal",
    "/backend",
    "/comparison",
  ]);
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
  // Before the numbers, however narrow the window is.
  expect(
    screen
      .getByText("Under way")
      .compareDocumentPosition(screen.getByRole("heading", { name: "How much it is used" })),
  ).toBe(Node.DOCUMENT_POSITION_FOLLOWING);
  expect(screen.getByRole("link", { name: "The adoption of keys of the backend" })).toHaveAttribute(
    "href",
    "/comparison?view=adoption",
  );
  expect(screen.getByText("None has ended yet.")).toBeInTheDocument();
});

test("in Spanish, and what the server says stays as it says it", async () => {
  language.choose("es");
  open({ json: status });
  expect(
    await screen.findByText("El servidor da servicio, y hay 2 cosas que mirar"),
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
    "GET /api/v1/server": { json: { ...example("getServer"), in_lab: true } },
    "GET /api/v1/metrics": { json: metrics },
  });
  render(<OverviewScreen />);
  await pass(1);
  expect(screen.getByText("The server is serving, with 2 things to look at")).toBeInTheDocument();
  expect(screen.getByText("It is a laboratory")).toBeInTheDocument();
  now = { status: 503, code: "catalogue_unavailable" };
  await pass(16);
  expect(screen.queryByText(/^The server is serving/)).toBeNull();
  expect(
    screen.getByText("The server does not answer, and nobody knows whether it serves"),
  ).toBeInTheDocument();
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
    "GET /api/v1/server": { status: 503, code: "catalogue_unavailable", detail: "no route" },
    "GET /api/v1/metrics": { status: 429, code: "too_many_requests" },
  });
  render(<OverviewScreen />);
  expect(screen.getAllByRole("status").map((it) => it.textContent)).toEqual([
    "Loading how the server is",
    "Loading the numbers of the server",
    "Loading what the server is",
  ]);
  await screen.findByText("Could not load what the server is");
  await screen.findByText("Could not load the numbers of the server");
  const [first, , third] = await screen.findAllByRole("alert");
  expect(first).toHaveTextContent("The server failed, and its log says why.");
  expect(third).toHaveTextContent("The catalogue of the server does not answer.");
  now = { json: well };
  const [again] = screen.getAllByRole("button", { name: "Try again" });
  if (again === undefined) throw new Error("There is no button.");
  await userEvent.click(again);
  expect(await screen.findByText("The server is serving")).toBeInTheDocument();
});

test("how much it is used: a few numbers, and what was asked for by operation", async () => {
  open({ json: well });
  const bars = within(await screen.findByRole("list", { name: "Requests by operation" }));
  expect(bars.getAllByRole("listitem").map((it) => it.textContent)).toEqual([
    "Get30,215",
    "Sign5,120",
    "SignatureVerify5,098",
    "Create1,204",
  ]);
  expect(texts("definition").slice(0, 8)).toEqual([
    "41,637",
    "4 refused or failed",
    "1,200",
    "In the last comparison",
    "9",
    "of 256 at most",
    "12.5 seconds",
    "In the journal",
  ]);
  // There is one answer yet, and no line comes of one.
  expect(screen.queryByText(/^Requests in a minute/)).toBeNull();
});

test("for how long an operation is open is said, and what the catalogue does not say is not known", async () => {
  const change = (name: string, samples: { labels: object; value: number }[]) => ({
    ...metrics,
    items: metrics.items.map((it) => (it.name === name ? { ...it, samples } : it)),
  });
  const late = change("kmipkit_journal_oldest_seconds", [{ labels: {}, value: 7200 }]);
  const { unmount } = open({ json: well }, { json: late });
  expect(await screen.findByRole("link", { name: "2 hours" })).toHaveAttribute("href", "/journal");
  unmount();
  open({ json: well }, { json: change("kmipkit_comparison_objects", []) });
  expect(await screen.findByText("Not known now")).toBeInTheDocument();
});

test("ten operations have eight bars and the others, and a server that nobody asked says so", async () => {
  const requests = (samples: object[]) => ({
    json: {
      ...metrics,
      items: [{ name: "kmipkit_requests_total", type: "counter", help: "", samples }],
    },
  });
  const ten = Array.from({ length: 10 }, (_, at) => ({
    labels: { operation: `Op${at}`, result: "success" },
    value: 10 + at,
  }));
  const { unmount } = open({ json: well }, requests(ten));
  const bars = await screen.findByRole("list", { name: "Requests by operation" });
  expect(within(bars).getAllByRole("listitem")).toHaveLength(9);
  expect(within(bars).getByText("The others").parentElement).toHaveTextContent("21");
  unmount();
  open({ json: well }, requests([]));
  expect(await screen.findByText(/^Nobody has asked for anything/)).toBeInTheDocument();
  expect(screen.getByText("None was refused or failed")).toBeInTheDocument();
});

describe("with a clock", () => {
  afterEach(() => {
    vi.useRealTimers();
  });

  test("the requests in a minute are a line once there are two values of it", async () => {
    vi.useFakeTimers();
    let seconds = 0;
    serve({
      "GET /api/v1/status": { json: well },
      "GET /api/v1/server": { json: example("getServer") },
      "GET /api/v1/metrics": () => {
        seconds += 15;
        const at = new Date(Date.parse(metrics.at) + seconds * 1000).toISOString();
        return { json: { ...metrics, at } };
      },
    });
    render(<OverviewScreen />);
    await pass(16);
    expect(screen.queryByText(/^Requests in a minute/)).toBeNull();
    await pass(15);
    expect(screen.getByText(/^Requests in a minute/)).toBeInTheDocument();
  });
});
