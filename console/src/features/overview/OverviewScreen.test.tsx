import { expect, test } from "vitest";

import type { Schemas } from "#api";
import type { Sentence } from "#lib/sentence";
import { language } from "#i18n";
import { example, expectAccessible, render, type Said, screen, serve, userEvent } from "#test";

import { OverviewScreen } from "./OverviewScreen";

type Status = Schemas["Status"];

const said = (text: string) => text as Sentence;
const status = example("getStatus");
const well: Status = { ...status, degraded: [] };
const compared = status.comparison.last;
if (compared === null) throw new Error("The example has a comparison.");
const { found } = compared;

function open(now: Said, server: Said = { json: example("getServer") }) {
  const asked = serve({ "GET /api/v1/status": now, "GET /api/v1/server": server });
  return { asked, ...render(<OverviewScreen />) };
}

test("what is wrong is said first, each with why it is so and where it is mended", async () => {
  const { container } = open({ json: status });
  expect(
    await screen.findByRole("heading", { level: 2, name: "What is wrong, though it serves" }),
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
  expect(screen.getByText("Serving, and something is wrong")).toBeInTheDocument();
  expect(screen.getByText(/^Of 1,200 objects with a key: 1 gone, 0 different/)).toBeInTheDocument();
  // What it is, which comes apart.
  expect(await screen.findByText("127.0.0.1:9464")).toBeInTheDocument();
  expect(screen.getByText(/^It is built on /)).toHaveAttribute("lang", "en");
  await expectAccessible(container);
});

test("when all is well nothing is said to be wrong, and each thing takes a line", async () => {
  const last = { ...compared, found: { ...found, gone: 0 } };
  open({ json: { ...well, comparison: { ...well.comparison, last } } });
  expect(await screen.findByText("Serving")).toBeInTheDocument();
  expect(screen.getByText("Working")).toBeInTheDocument();
  expect(
    screen.getByText("The catalogue and the backend agree: 1,200 objects with a key."),
  ).toBeInTheDocument();
  expect(screen.getAllByRole("heading", { level: 2 }).map((it) => it.textContent)).toEqual([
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
  await screen.findByText("Not serving");
  expect(screen.getAllByRole("heading", { level: 2 }).map((it) => it.textContent)).toEqual([
    "Why it cannot serve",
    "What is wrong besides",
    "The server",
  ]);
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
  expect(screen.getAllByRole("link").map((it) => it.getAttribute("href"))).toEqual([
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
    await screen.findByRole("heading", { level: 2, name: "Qué va mal, aunque dé servicio" }),
  ).toBeInTheDocument();
  expect(
    screen.getByText("El fichero de configuración no se ha podido volver a leer"),
  ).toBeInTheDocument();
  expect(screen.getByText(/^the configuration was not read again/)).toHaveAttribute("lang", "en");
  expect(
    screen.getByText(/^De 1200 objetos con clave: 1 sin ella en el backend/),
  ).toBeInTheDocument();
  expect(screen.getByRole("link", { name: "Ver la configuración" })).toBeInTheDocument();
});

test("while it comes it says so, and each part fails by itself", async () => {
  let now: Said = { status: 500, code: "internal", detail: "it failed" };
  serve({
    "GET /api/v1/status": () => now,
    "GET /api/v1/server": { status: 503, code: "catalogue_unavailable", detail: "no route" },
  });
  render(<OverviewScreen />);
  expect(screen.getAllByRole("status").map((it) => it.textContent)).toEqual([
    "Loading how the server is",
    "Loading what the server is",
  ]);
  const [first, second] = await screen.findAllByRole("alert");
  expect(first).toHaveTextContent("The server failed, and its log says why.");
  expect(second).toHaveTextContent("The catalogue of the server does not answer.");
  now = { json: well };
  const [again] = screen.getAllByRole("button", { name: "Try again" });
  if (again === undefined) throw new Error("There is no button.");
  await userEvent.click(again);
  expect(await screen.findByText("Serving")).toBeInTheDocument();
});
