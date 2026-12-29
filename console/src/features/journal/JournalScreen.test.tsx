import { expect, test } from "vitest";

import {
  example,
  expectAccessible,
  render,
  type Said,
  screen,
  serve,
  userEvent,
  where,
  within,
} from "#test";

import { language } from "#i18n";

import { JournalScreen } from "./JournalScreen";

const look = "GET /api/v1/journal";
const journal = example("listJournal");
const status = example("getStatus");
const [entry] = journal.items;
const id = "7be4d093-16fc-4a8e-9c52-d8a03f6e21b7";

/** What the server counts: how many are open, and for how many seconds the oldest. */
function counted(open: number, oldest: number) {
  const values = { kmipkit_journal_open: open, kmipkit_journal_oldest_seconds: oldest };
  const metrics = example("getMetrics");
  const items = Object.entries(values).map(([name, value]) => ({
    ...metrics.items.find((it) => it.name === name),
    samples: [{ labels: {}, value }],
  }));
  return { json: { ...metrics, items } };
}

function draw(
  answer: Said | (() => Promise<Said>),
  now: Partial<typeof status> = {},
  metrics: Said = { json: example("getMetrics") },
) {
  const asked = serve({
    [look]: answer,
    [`${look}?cursor=two`]: { json: { items: [{ ...entry, id: 2 }], next: null } },
    "GET /api/v1/status": { json: { ...status, ...now } },
    "GET /api/v1/metrics": metrics,
  });
  return { asked, ...render(<JournalScreen />, { at: "/journal" }) };
}

test("what is half done says since when, how it goes and, when it is opened, why and what to do", async () => {
  const { container } = draw({ json: journal });
  const line = within(await screen.findByRole("listitem"));
  expect(line.getByText("Creating a key")).toBeInTheDocument();
  expect(line.getByText("Tried 2 times")).toBeInTheDocument();
  await userEvent.click(line.getByText("Creating a key"));
  const why = await line.findByText("Unavailable: the backend did not answer in time");
  expect(why).toHaveAttribute("lang", "en");
  expect(
    line.getByText(/^Wait\. The client that was told that it failed asks/),
  ).toBeInTheDocument();
  expect(line.getByText("journal.look_for_seconds")).toBeInTheDocument();
  // The object of a creation is not in the catalogue yet: there is nowhere to go but its lines.
  expect(line.getAllByRole("link")).toHaveLength(1);
  expect(line.getByRole("link")).toHaveAttribute("href", `/audit?object=${id}`);
  await expectAccessible(container);
});

test.each([
  ["Destroy", "Destroying a key", /^It finishes it/],
  ["State", "Changing a state", /^It asks the backend for the state/],
  ["Attributes", "Changing attributes", /^It asks the backend what the key has/],
  ["Replace", "Destroying a key that another replaced", /^It destroys the old key/],
])("%s says what the server does, and goes to its object", async (kind, title, server) => {
  draw({ json: { items: [{ ...entry, kind, attempts: 0, last_error: null }], next: null } });
  await userEvent.click(await screen.findByText(title));
  expect(screen.getByText("Not looked at yet")).toBeInTheDocument();
  expect(await screen.findByText(server)).toBeInTheDocument();
  expect(screen.getByText(/^The server has not had to look at it/)).toBeInTheDocument();
  expect(screen.getByRole("link", { name: id })).toHaveAttribute("href", `/objects/${id}`);
});

test("how much waits and for how long come first, and nobody says here whether it is too long", async () => {
  const first = draw({ json: journal });
  expect(
    await screen.findByText("1 operation is half done, the oldest for 12.5 seconds"),
  ).toBeInTheDocument();
  expect(screen.getByText(/^The server settles them by itself/)).toBeInTheDocument();
  first.unmount();

  const second = draw({ json: journal }, {}, counted(3, 7200));
  expect(
    await screen.findByText("3 operations are half done, the oldest for 2 hours"),
  ).toBeInTheDocument();
  second.unmount();

  // What the list has ended since, and the page does not ask for it by itself.
  const third = draw({ json: journal }, {}, counted(0, 0));
  expect(await screen.findByText(/^Nothing was half done the last time/)).toBeInTheDocument();
  third.unmount();

  // Without the numbers there is the list all the same.
  draw({ json: journal }, {}, { status: 500, code: "internal" });
  expect(await screen.findByText("Creating a key")).toBeInTheDocument();
});

test("there may be more", async () => {
  draw({ json: { ...journal, next: "two" } });
  await userEvent.click(await screen.findByRole("button", { name: "Show more" }));
  expect(await screen.findByText("2 in all.")).toBeInTheDocument();
  expect(screen.getAllByRole("listitem")).toHaveLength(2);
});

test("with nothing half done there is nothing to do", async () => {
  draw({ json: { items: [], next: null } });
  expect(await screen.findByText("Nothing is half done")).toBeInTheDocument();
});

test("while it comes, and when it fails", async () => {
  let answer: (said: Said) => void = () => undefined;
  draw(() => new Promise((resolve) => (answer = resolve)));
  expect(await screen.findByText("Loading the journal")).toBeInTheDocument();
  answer({ status: 503, code: "catalogue_unavailable" });
  expect(await screen.findByRole("alert")).toHaveTextContent("Could not load the journal");
});

test("what keeps the server from settling it is said, with where to go", async () => {
  const why = "the socket of the plugin does not answer" as (typeof status)["backend"]["why"];
  const { unmount } = draw({ json: journal }, { backend: { state: "down", why } });
  expect(await screen.findByText(/^The backend is down/)).toBeInTheDocument();
  expect(screen.getByText("the socket of the plugin does not answer")).toBeInTheDocument();
  // It is not normal then, whatever its age is.
  expect(screen.queryByText(/^That is normal/)).toBeNull();
  expect(screen.getByRole("link", { name: "Go to the backend" })).toHaveAttribute(
    "href",
    "/backend",
  );
  unmount();

  const second = draw({ json: journal }, { backend: { state: "settling", why: null } });
  expect(await screen.findByText(/^The backend is back/)).toBeInTheDocument();
  second.unmount();

  const restored = { why: "another table" as NonNullable<typeof why>, compared: false };
  draw({ json: journal }, { restored });
  expect(await screen.findByText(/^The catalogue was restored from a copy/)).toBeInTheDocument();
  expect(screen.getByRole("link", { name: "Go to the comparison" })).toHaveAttribute(
    "href",
    "/comparison",
  );
});

test("in Spanish, and what the server says stays as it is", async () => {
  language.choose("es");
  draw({ json: journal });
  await userEvent.click(await screen.findByText("Creación de una clave"));
  expect(screen.getByText("Intentado 2 veces")).toBeInTheDocument();
  expect(await screen.findByText(/^Esperar\. El cliente al que se le dijo/)).toBeInTheDocument();
  expect(screen.getByText("Unavailable: the backend did not answer in time")).toBeInTheDocument();
});

test("where there are several tenants each operation says its own under its object, and it is a filter", async () => {
  const ofAcme = { json: { ...journal, items: [{ ...entry, tenant: "acme" }] } };
  serve({
    [look]: ofAcme,
    [`${look}?tenant=acme`]: ofAcme,
    [`${look}?tenant=nobody`]: { json: { items: [], next: null } },
    "GET /api/v1/status": { json: status },
    "GET /api/v1/metrics": { json: example("getMetrics") },
  });
  render(<JournalScreen />, { at: "/journal" });
  const line = within(await screen.findByRole("listitem"));
  await userEvent.click(line.getByText("Creating a key"));
  expect(line.getByText("Tenant: acme")).toBeInTheDocument();
  expect(await line.findByRole("link", { name: /^What the audit trail says/ })).toHaveAttribute(
    "href",
    `/audit?object=${id}&tenant=acme`,
  );
  const box = screen.getByRole("combobox", { name: "Tenant" });
  await userEvent.type(box, "acme{Enter}");
  expect(where()).toBe("/journal?tenant=acme");
  await userEvent.click(await screen.findByRole("button", { name: "Take away Tenant: acme" }));
  expect(where()).toBe("/journal");
  await userEvent.type(box, "nobody{Enter}");
  expect(await screen.findByText("Nothing of nobody is half done")).toBeInTheDocument();
});

test("in a server with one tenant no word of it is there", async () => {
  draw({ json: journal });
  const line = within(await screen.findByRole("listitem"));
  await userEvent.click(line.getByText("Creating a key"));
  await line.findByText("Attempts that did not settle it");
  expect(screen.queryByText(/tenant/i)).toBeNull();
});
