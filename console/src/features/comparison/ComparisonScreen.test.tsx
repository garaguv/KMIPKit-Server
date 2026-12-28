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
  where,
  within,
} from "#test";

import { language } from "#i18n";

import { ComparisonScreen } from "./ComparisonScreen";

const status = example("getStatus");
const run = example("getComparisonRun");
const counts = { objects: 9, listed: 9, gone: 0, back: 0, different: 0, unknown: 0, changing: 0 };
type Sentence = NonNullable<typeof run.why>;
const says = (text: string) => text as Sentence;

/** The screen, with a server whose answers may change. */
function draw({
  as = ["look", "change"],
  at = "/comparison",
  ...given
}: {
  as?: ("look" | "change")[];
  at?: string;
  status?: Partial<typeof status>;
  run?: Said | (() => Promise<Said>);
  adoption?: Said;
  begin?: Said;
  stop?: Said;
  accept?: Said;
} = {}) {
  const server = {
    status: { ...status, ...given.status },
    run: given.run ?? { json: run },
    adoption: given.adoption ?? { json: example("getAdoption") },
  };
  const all = serve({
    "GET /api/v1/status": () => ({ json: server.status }),
    "GET /api/v1/comparison/run": () =>
      typeof server.run === "function" ? server.run() : server.run,
    "POST /api/v1/comparison/run": given.begin ?? { json: example("runComparison") },
    "DELETE /api/v1/comparison/run": given.stop ?? { json: example("stopComparison") },
    "GET /api/v1/adoption": () => server.adoption,
    "POST /api/v1/restored/accept": given.accept ?? { json: example("acceptRestored") },
  });
  const view = render(<ComparisonScreen />, { at, as: { may: as } });
  /** What was asked for and leaves a line in the audit trail. */
  const asked = () =>
    all.map(({ method, path }) => `${method} ${path}`).filter((it) => !it.endsWith("/status"));
  return { server, all, asked, ...view };
}
const section = async (name: string) => within(await screen.findByRole("region", { name }));

test("first whether they agree and how many of each, and then each difference with what to do", async () => {
  const { container, asked } = draw();
  const here = await section("Asked for here");
  expect(await here.findByText("The catalogue and the backend do not agree")).toBeInTheDocument();
  expect(here.getByText(/^1,200 objects with a key, and 1,200 keys in the backend/)).toBeVisible();

  const gone = await section("Gone");
  expect(gone.getByText(/^Look for the key in the backend/)).toBeInTheDocument();
  expect(gone.getByRole("link", { name: /^2a9e46f8/ })).toHaveAttribute(
    "href",
    "/objects/2a9e46f8-71bc-4a05-8d3e-f6b1092c57ea",
  );
  expect(gone.getByText("The object says so already")).toBeInTheDocument();

  const different = await section("Different");
  const row = different.getAllByRole("row").at(-1) ?? container;
  expect(row).toHaveTextContent(/State.*Active.*Deactivated/);

  const unknown = await section("Unknown");
  expect(unknown.getByText("Symmetric, AES, 256 bits")).toBeInTheDocument();
  expect(unknown.getByText("It never leaves")).toBeInTheDocument();
  expect(screen.queryByRole("region", { name: "Back" })).toBeNull();
  expect(asked()).toEqual(["GET /api/v1/comparison/run"]);
  await expectAccessible(container);
});

test("the comparison of the server is that of the status, with the way to the objects whose key is gone", async () => {
  draw();
  const last = await section("What the server compares by itself");
  expect(await last.findByRole("link", { name: "1" })).toHaveAttribute(
    "href",
    "/objects?key_gone=true",
  );
  expect(last.getByText("Not known")).toBeInTheDocument();
  expect(last.getByText("1 day")).toBeInTheDocument();
});

test.each([
  ["they agree", {}, "The catalogue and the backend agree"],
  ["there are only others", { unknown: 3 }, /^Every key of the catalogue is right/],
  ["one is back", { back: 1 }, "The catalogue and the backend do not agree"],
])("%s", async (_, some, title) => {
  const comparison = {
    ...status.comparison,
    last: { ended_at: "2026-12-27T07:04:52Z", found: { ...counts, ...some } },
  };
  draw({ status: { comparison }, run: { json: { ...run, state: "never", found: null } } });
  const last = await section("What the server compares by itself");
  expect(await last.findByText(title)).toBeInTheDocument();
});

test("the server has not compared yet, or could not, and nobody asked for it here", async () => {
  const never: Said = { json: { ...run, state: "never", found: null, differences: [] } };
  const none = { ...status.comparison, last: null };
  const { unmount } = draw({ status: { comparison: none }, run: never });
  expect(await screen.findByText("The server has not compared them yet")).toBeInTheDocument();
  expect(await screen.findByText(/^Nobody has asked for one here/)).toBeInTheDocument();
  unmount();
  const failed = says("the backend lists no keys: Unavailable");
  draw({ status: { comparison: { ...none, failed } }, run: never });
  expect(await screen.findByText("The last one did not get to its end")).toBeInTheDocument();
  expect(screen.getByText(failed)).toHaveAttribute("lang", "en");
});

test("one that did not end says why, and that there may be more", async () => {
  draw({ run: { json: example("stopComparison") } });
  const alert = await screen.findByRole("alert");
  expect(alert).toHaveTextContent("It was stopped before its end");
  expect(alert).toHaveTextContent("there may be more");
  expect(await section("Gone")).toBeDefined();
});

test("what the backend does not say is told in the words of the server, and what is left out is counted", async () => {
  const text = says("the backend does not say what it is: Denied");
  const what = [{ name: null, here: null, there: null, text }];
  const differences = [
    { kind: "different", object: "a/b", what },
    { kind: "back", object: "c" },
  ];
  draw({ run: { json: { ...run, differences, differences_left_out: 1200 } } });
  expect((await section("Different")).getByText(text)).toHaveAttribute("lang", "en");
  expect(screen.getByRole("link", { name: "a/b" })).toHaveAttribute("href", "/objects/a%2Fb");
  expect((await section("Back")).getByText(/^There is nothing to do/)).toBeInTheDocument();
  expect(screen.getByText(/^1,200 more were found and are not here/)).toBeInTheDocument();
});

test("while it comes, and when it fails", async () => {
  let answer: (said: Said) => void = () => undefined;
  draw({ run: () => new Promise((resolve) => (answer = resolve)) });
  expect(
    await screen.findByText("Loading the last comparison that was asked for here"),
  ).toBeInTheDocument();
  answer({ status: 503, code: "catalogue_unavailable" });
  expect(await screen.findByRole("alert")).toHaveTextContent("catalogue_unavailable");
});

test("who may only look is offered nothing to change, and what was asked for here is asked when it is opened", async () => {
  const { asked } = draw({ as: ["look"], run: { status: 403, code: "changes_off" } });
  await section("What the server compares by itself");
  expect(screen.queryByRole("button", { name: "Compare now" })).toBeNull();
  expect(asked()).toEqual([]);
  await userEvent.click(screen.getByText("Asked for here"));
  expect(await screen.findByRole("alert")).toHaveTextContent("changes_off");
  expect(asked()).toEqual(["GET /api/v1/comparison/run"]);
});

test("who may only look sees the differences, and is not offered to adopt", async () => {
  draw({ as: ["look"] });
  await userEvent.click(await screen.findByText("Asked for here"));
  expect((await section("Unknown")).queryByRole("button", { name: "Adopt" })).toBeNull();
  expect(screen.queryByRole("button", { name: "Compare now" })).toBeNull();
});

test("a comparison that is refused says why", async () => {
  draw({ begin: { status: 409, code: "busy" } });
  await userEvent.click(await screen.findByRole("button", { name: "Compare now" }));
  const said = await screen.findByText("The comparison did not begin");
  expect(said.closest("[role=alert]")).toHaveTextContent("busy");
});

test("while an adoption is under way none can begin", async () => {
  draw({ status: { under_way: ["adoption"] } });
  expect(
    await screen.findByText(/^The adoption of keys of the backend is under way/),
  ).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Compare now" })).toBeDisabled();
});

describe("with a clock", () => {
  beforeEach(() => {
    vi.useFakeTimers();
  });
  afterEach(() => {
    vi.useRealTimers();
  });

  test("it goes on until the status says that it ended, and may be stopped", async () => {
    const { server, asked } = draw({ run: { json: { ...run, state: "never", found: null } } });
    await pass(1);
    server.status = { ...status, under_way: ["comparison"] };
    fireEvent.click(screen.getByRole("button", { name: "Compare now" }));
    await pass(1);
    expect(screen.getByRole("progressbar", { name: "Comparing" })).toBeInTheDocument();
    const begun = ["GET /api/v1/comparison/run", "POST /api/v1/comparison/run"];
    await pass(120);
    expect(asked()).toEqual(begun);

    server.status = status;
    server.run = { json: example("stopComparison") };
    fireEvent.click(screen.getByRole("button", { name: "Stop" }));
    await pass(30);
    expect(screen.getByText("It was stopped before its end")).toBeInTheDocument();
    expect(screen.queryByRole("progressbar")).toBeNull();
    expect(asked().slice(0, 3)).toEqual([...begun, "DELETE /api/v1/comparison/run"]);
  });
});

test("one that cannot be stopped says why while it goes on", async () => {
  draw({
    status: { under_way: ["comparison"] },
    stop: { status: 503, code: "catalogue_unavailable" },
  });
  await userEvent.click(await screen.findByRole("button", { name: "Stop" }));
  const said = await screen.findByText("It was not stopped");
  expect(said.closest("[role=alert]")).toHaveTextContent("catalogue_unavailable");
});

test("in Spanish, with the names of KMIP as they are", async () => {
  language.choose("es");
  draw();
  const different = await section("Distintas");
  expect(different.getByText("Deactivated")).toBeInTheDocument();
  expect(different.getByText("En el catálogo")).toBeInTheDocument();
  const [first] = await screen.findAllByText("El catálogo y el backend no coinciden");
  expect(first).toBeInTheDocument();
});

describe("a catalogue that was restored from a copy", () => {
  const why = says("its table is another one");

  test("waits for a comparison before it can be accepted", async () => {
    draw({ status: { restored: { why, compared: false } } });
    expect(await screen.findByText(why)).toBeInTheDocument();
    expect(screen.getByText(/^First compare it with the backend/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Accept this catalogue" })).toBeDisabled();
    expect(await screen.findByText(/so this means something else$/)).toBeInTheDocument();
    expect((await section("Unknown")).queryByRole("button", { name: "Adopt" })).toBeNull();
  });

  test("who may only look is told who may accept it", async () => {
    draw({ as: ["look"], status: { restored: { why, compared: true } } });
    expect(await screen.findByText(/^To accept it takes a client/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Accept this catalogue" })).toBeNull();
  });

  test("is accepted once its name is typed, and what was half done is said with what to look at", async () => {
    const { server, asked } = draw({ status: { restored: { why, compared: true } } });
    await userEvent.click(await screen.findByRole("button", { name: "Accept this catalogue" }));
    const dialog = within(screen.getByRole("dialog"));
    expect(dialog.getByText(/It cannot be undone\.$/)).toBeInTheDocument();
    expect(dialog.getByText(/^What was done since the copy is not in it/)).toBeInTheDocument();
    const yes = dialog.getByRole("button", { name: "Accept this catalogue" });
    expect(yes).toBeDisabled();
    await userEvent.type(dialog.getByRole("textbox"), "Example KMS");
    server.status = status;
    await userEvent.click(yes);

    expect(await screen.findByText("The server performs what it is asked")).toBeInTheDocument();
    const table = within(screen.getByRole("table", { name: /^What the copy had half done/ }));
    expect(table.getByText("Creating a key")).toBeInTheDocument();
    expect(table.getByText(/^If the backend made the key, it is unknown/)).toBeInTheDocument();
    expect(table.queryByRole("link")).toBeNull();
    expect(screen.queryByText(why)).toBeNull();
    expect(asked()).toContain("POST /api/v1/restored/accept");
  });

  test("if it is refused the dialog says why and stays", async () => {
    draw({
      status: { restored: { why, compared: true } },
      accept: { status: 409, code: "not_compared" },
    });
    await userEvent.click(await screen.findByRole("button", { name: "Accept this catalogue" }));
    const dialog = within(screen.getByRole("dialog"));
    await userEvent.type(dialog.getByRole("textbox"), "Example KMS{Enter}");
    expect(await dialog.findByRole("alert")).toHaveTextContent("No comparison has ended");
  });
});

test("a key that no object has goes to the adoption, by what the backend calls it", async () => {
  draw();
  const unknown = await section("Unknown");
  serve({
    "GET /api/v1/status": { json: status },
    "GET /api/v1/adoption": { json: example("getAdoption") },
    "GET /api/v1/clients": { json: example("listClients") },
    "GET /api/v1/plugin": {
      json: {
        ...example("getPlugin"),
        capabilities: { ...example("getPlugin").capabilities, listing: "Full" },
      },
    },
  });
  await userEvent.click(unknown.getByRole("button", { name: "Adopt" }));
  expect(where()).toBe("/comparison?view=adoption");
  expect(await screen.findByDisplayValue("CKA_ID 0a1b")).toBeInTheDocument();
});
