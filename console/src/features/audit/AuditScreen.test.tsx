import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";

import {
  act,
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

import { AuditScreen } from "./AuditScreen";

const audit = "GET /api/v1/audit";
const lines = example("listAuditLines");
const page = (some: Partial<typeof lines>) => ({ json: { ...lines, ...some } });
const list = () => screen.findByRole("list", { name: "Audit trail" });
/** The line of the trail that says something. */
const lineOf = async (text: string) => {
  const all = within(await list()).getAllByRole("listitem");
  const found = all.find((it) => it.textContent.includes(text));
  if (found === undefined) throw new Error(`No line says ${text}`);
  return within(found);
};

test("each line says who, what, by which door and how it ended, as the trail has it", async () => {
  serve({ [audit]: { json: lines } });
  const { container } = render(<AuditScreen />, { at: "/audit" });
  const denied = await lineOf("PermissionDenied");
  expect(denied.getByText("Get")).toBeInTheDocument();
  expect(denied.getByText("backup, by tls ttlv")).toBeInTheDocument();
  expect(denied.getByText("Failed")).toBeInTheDocument();
  const looked = await lineOf("console: getObject");
  expect(looked.getByText("vera, of operators, by console json")).toBeInTheDocument();
  const byItself = await lineOf("journal: Destroy");
  expect(byItself.getByText("The server by itself")).toBeInTheDocument();
  expect(byItself.getByText("Done")).toBeInTheDocument();
  expect(screen.getByText("About to be tried", { ignore: "option" })).toBeInTheDocument();
  expect(screen.getByText(/^11 in all\. Looked at 11 lines, back to Dec 27, 2026/)).toBeVisible();
  const [day] = screen.getAllByRole("heading", { level: 2 });
  expect(day).toHaveTextContent(/^Sunday, December 27, 2026/);
  await expectAccessible(container);
});

test("a line opens, with all that its hashes are of and the way to its object and to its request", async () => {
  serve({ [audit]: { json: lines } });
  render(<AuditScreen />, { at: "/audit" });
  const first = await lineOf("console: getObject");
  await userEvent.click(first.getByText("console: getObject"));
  expect(await first.findByRole("link", { name: /^91b2e7d4/ })).toHaveAttribute(
    "href",
    "/objects/91b2e7d4-05fa-4f63-b1c8-7d2e9a604f13",
  );
  expect(first.getByText("2026-12-27T18:20:32.904417Z", { selector: "span" })).toBeInTheDocument();
  expect(first.getByText("It waits for it, about a second")).toBeInTheDocument();
  expect(first.getByRole("link", { name: "All the lines of this request" })).toHaveAttribute(
    "href",
    "/audit?request=372a29b600be5adbc14805f7756e0124",
  );

  const changed = await lineOf("Configuration");
  await userEvent.click(changed.getByText("Configuration"));
  // In the line, and in all that it says.
  expect(await changed.findAllByText('in: user "tomas" of client "operators"')).toHaveLength(2);

  const nobody = await lineOf("(unknown)");
  await userEvent.click(nobody.getByText("reports", { exact: false }));
  expect(await nobody.findByText(/It is not a user of the client/)).toBeInTheDocument();
});

test("what the address asks for is asked, said and written in the controls", async () => {
  const asked = serve({
    [`${audit}?client=app%20one&result=failed&from=2026-12-27T00%3A00%3A00Z`]: { json: lines },
  });
  render(<AuditScreen />, {
    at: "/audit?from=2026-12-27T00:00:00Z&client=app%20one&result=failed&other=1",
  });
  await list();
  expect(asked).toHaveLength(1);
  expect(
    screen.getByText(/^Filtered by Client: app one, How it ended: Failed, Since: Dec 2/),
  ).toBeInTheDocument();
  expect(screen.getByRole("combobox", { name: "Client" })).toHaveValue("app one");
  expect(screen.getByRole("combobox", { name: "How it ended" })).toHaveValue("failed");
  // All of them are in sight, since when too.
  expect(screen.getByText("More filters")).toBeInTheDocument();
  expect(screen.queryByRole("combobox", { name: "User" })).toBeNull();
});

test("one filter is taken away, and the rest stay", async () => {
  serve({
    [`${audit}?client=app&result=failed`]: { json: lines },
    [`${audit}?client=app`]: { json: lines },
  });
  render(<AuditScreen />, { at: "/audit?client=app&result=failed" });
  await list();
  await userEvent.click(screen.getByRole("button", { name: "Take away How it ended: Failed" }));
  expect(where()).toBe("/audit?client=app");
  await list();
});

test("what is pasted with spaces or dashes is asked for without them", async () => {
  const request = "15d334978ef5bf4d9da745a91103d937";
  const asked = serve({
    [audit]: { json: lines },
    [`${audit}?object=c4d81f07&request=${request}`]: { json: lines },
  });
  render(<AuditScreen />, { at: "/audit" });
  await list();
  await userEvent.click(screen.getByRole("textbox", { name: "Object" }));
  await userEvent.paste(" c4d81f07 ");
  await userEvent.click(screen.getByText("More filters"));
  await userEvent.click(await screen.findByRole("textbox", { name: "Request" }));
  await userEvent.paste("15d33497-8ef5-bf4d-9da7-45a91103d937 ");
  await userEvent.click(screen.getByRole("button", { name: "Search" }));
  expect(where()).toBe(`/audit?object=c4d81f07&request=${request}`);
  await list();
  expect(asked).toHaveLength(2);
});

test("nothing is asked while it is written, and searching again asks again", async () => {
  const asked = serve({
    [audit]: { json: lines },
    [`${audit}?operation=journal%3A%20Create`]: page({ items: [], looked_at: 11 }),
  });
  render(<AuditScreen />, { at: "/audit" });
  await list();
  const operation = screen.getByRole("combobox", { name: "Operation" });
  await userEvent.type(operation, "journal: Create");
  expect(asked).toHaveLength(1);
  await userEvent.keyboard("{Enter}");
  expect(await screen.findByText("There is no line like that")).toBeInTheDocument();
  expect(where()).toBe("/audit?operation=journal%3A+Create");
  // What it was filtered by is said though nothing is found.
  expect(
    screen.getByRole("button", { name: "Take away Operation: journal: Create" }),
  ).toBeInTheDocument();
  await userEvent.click(screen.getByRole("button", { name: "Search" }));
  expect(asked).toHaveLength(3);
  await userEvent.click(screen.getByRole("button", { name: "Clear the filters" }));
  await list();
  expect(where()).toBe("/audit");
  expect(screen.getByRole("combobox", { name: "Operation" })).toHaveValue("");
});

test("what was written and not searched for yet is there after looking at the chain", async () => {
  const asked = serve({
    [`${audit}?client=app`]: { json: lines },
    "GET /api/v1/audit/chain": { json: example("getAuditChain") },
    "GET /api/v1/audit/verification": { json: example("getAuditVerification") },
    "GET /api/v1/status": { json: example("getStatus") },
  });
  render(<AuditScreen />, { at: "/audit?client=app" });
  await userEvent.type(await screen.findByRole("combobox", { name: "Operation" }), "Destroy");
  await userEvent.click(screen.getByRole("tab", { name: "The chain" }));
  await userEvent.click(screen.getByRole("tab", { name: "Lines" }));
  expect(screen.getByRole("combobox", { name: "Operation" })).toHaveValue("Destroy");
  expect(screen.getByRole("combobox", { name: "Client" })).toHaveValue("app");
  expect(asked.every(({ path }) => !path.includes("operation"))).toBe(true);
});

test("a page with nothing and more behind it is not the end", async () => {
  const back = { items: [], looked_at: 100_000, back_to: "2026-12-20T10:00:00Z" };
  serve({
    [`${audit}?object=x`]: page({ ...back, next: "two" }),
    [`${audit}?object=x&cursor=two`]: page({ looked_at: 48_213 }),
  });
  render(<AuditScreen />, { at: "/audit?object=x" });
  expect(await screen.findByText(/None yet among the lines/)).toBeInTheDocument();
  expect(
    screen.getByText(/^0 shown\. Looked at 100,000 lines, back to Dec 20, 2026/),
  ).toBeInTheDocument();
  await userEvent.click(screen.getByRole("button", { name: "Show more" }));
  expect(await screen.findByText(/^11 in all\. Looked at 148,213 lines/)).toBeInTheDocument();
});

test("while it comes, and when it fails", async () => {
  let answer: (said: Said) => void = () => undefined;
  serve({ [audit]: () => new Promise((resolve) => (answer = resolve)) });
  render(<AuditScreen />, { at: "/audit" });
  expect(await screen.findByText("Loading the audit trail")).toBeInTheDocument();
  answer({ status: 503, code: "catalogue_unavailable", detail: "PostgreSQL does not answer" });
  const alert = await screen.findByRole("alert");
  expect(alert).toHaveTextContent("Could not load the audit trail");
  expect(alert).toHaveTextContent("catalogue_unavailable");
  expect(within(alert).getByRole("button", { name: "Try again" })).toBeInTheDocument();
});

test("in Spanish, and what the trail says stays as it is", async () => {
  language.choose("es");
  serve({ [audit]: { json: lines } });
  render(<AuditScreen />, { at: "/audit" });
  expect(await screen.findByRole("list", { name: "Auditoría" })).toBeInTheDocument();
  const looked = await screen.findAllByText("vera, de operators, por console json");
  expect(looked).toHaveLength(2);
  expect(screen.getByText("PermissionDenied")).toHaveAttribute("lang", "en");
  expect(
    screen.getByText(/^11 en total\. Se han mirado 11 líneas, hasta el 27 dic 2026/),
  ).toBeInTheDocument();
});

/** The part of the chain, with a server whose status is that of now. */
function drawChain(answers: { check?: Said; chain?: Said; begun?: Said } = {}) {
  const server = {
    status: { ...example("getStatus"), under_way: [] as "audit_verification"[] },
    check: answers.check ?? { json: example("getAuditVerification") },
  };
  const asked = serve({
    [audit]: { json: lines },
    [`${audit}?client=app`]: { json: lines },
    "GET /api/v1/status": () => ({ json: server.status }),
    "GET /api/v1/audit/verification": () => server.check,
    "GET /api/v1/audit/chain": answers.chain ?? { json: example("getAuditChain") },
    "POST /api/v1/audit/verification": answers.begun ?? { json: example("verifyAudit") },
  });
  const view = render(<AuditScreen />, { at: "/audit?view=chain" });
  return { server, asked, ...view };
}
const verification = example("getAuditVerification");
const chain = example("getAuditChain");

test("the chain is asked for only in its part, and the lines are not", async () => {
  const { asked, container } = drawChain();
  expect(await screen.findByText("The whole chain fits")).toBeInTheDocument();
  // In large letters and in no box: that is of what stops the server.
  const verdict = screen.getByText("The whole chain fits").closest("[role=alert]");
  expect(verdict).toHaveClass(/lead/);
  expect(verdict).not.toHaveClass(/filled/);
  expect(screen.getByText("vera, of operators")).toBeInTheDocument();
  expect(screen.getByText("Began").parentElement).toHaveTextContent(/2026/);
  expect(screen.getByText("48213")).toBeInTheDocument();
  expect(screen.getByText("All of them")).toBeInTheDocument();
  expect(asked.map(({ path }) => path)).not.toContain("/api/v1/audit");
  await expectAccessible(container);
});

test("a chain that is broken says where, and what to do first", async () => {
  const why = "the line at place 31 was changed";
  drawChain({ check: { json: { ...verification, state: "broken", why } } });
  const alert = await screen.findByRole("alert");
  expect(alert).toHaveTextContent("The chain is broken");
  expect(within(alert).getByText(why)).toHaveAttribute("lang", "en");
  expect(alert).toHaveTextContent("keep a copy of the database");
});

test("one that could not be read says that nobody knows", async () => {
  drawChain({ check: { json: { ...verification, state: "unread", why: "the key is another" } } });
  expect(await screen.findByRole("alert")).toHaveTextContent("Nobody knows whether the chain fits");
});

test("nobody asked for it, and no line has its place", async () => {
  drawChain({
    check: { json: { ...verification, state: "never" } },
    chain: { json: { ...chain, place: 0 } },
  });
  expect(await screen.findByText(/^Nobody has checked it here/)).toBeInTheDocument();
  expect(await screen.findByText(/^No line has its place/)).toBeInTheDocument();
});

test("lines that cannot be sent are said, and that the server stops for it", async () => {
  const failing = "the file /var/log/audit.jsonl: No space left on device";
  drawChain({ chain: { json: { ...chain, failing, stops_the_server: true } } });
  expect(await screen.findByText(failing)).toBeInTheDocument();
  expect(screen.getByText("The server performs nothing, because of the audit trail")).toBeVisible();
});

test("a server that stops for the trail says so before any line has its place", async () => {
  drawChain({
    chain: { json: { ...chain, place: 0, waiting: 9, failing: null, stops_the_server: true } },
  });
  expect(
    await screen.findByText("The server performs nothing, because of the audit trail"),
  ).toBeInTheDocument();
  expect(screen.getByText("9 lines")).toBeInTheDocument();
  expect(screen.queryByText(/^Write the last place/)).toBeNull();
});

test("a check that is refused says why", async () => {
  drawChain({ begun: { status: 409, code: "busy" } });
  await userEvent.click(await screen.findByRole("button", { name: "Check the whole chain" }));
  const said = await screen.findByText("The check did not begin");
  expect(said.closest("[role=alert]")).toHaveTextContent("The server is doing this already");
});

test("each part fails by itself", async () => {
  drawChain({ chain: { status: 500, code: "internal" } });
  expect(await screen.findByText("Could not load the end of the chain")).toBeInTheDocument();
  expect(await screen.findByText("The whole chain fits")).toBeInTheDocument();
});

test("the parts go one to the other by the address", async () => {
  drawChain();
  await userEvent.click(screen.getByRole("tab", { name: "Lines" }));
  expect(where()).toBe("/audit?view=lines");
  await userEvent.type(await screen.findByRole("combobox", { name: "Client" }), "app{Enter}");
  expect(where()).toBe("/audit?view=lines&client=app");
});

describe("with a clock", () => {
  beforeEach(() => {
    vi.useFakeTimers();
  });
  afterEach(() => {
    vi.useRealTimers();
  });

  test("a check goes on until the status says that it ended, and how it went is asked for once", async () => {
    const { server, asked } = drawChain({ check: { json: { ...verification, state: "never" } } });
    await pass(1);
    server.status.under_way = ["audit_verification"];
    fireEvent.click(screen.getByRole("button", { name: "Check the whole chain" }));
    await pass(1);
    const progress = screen.getByRole("progressbar", { name: "Checking the chain" });
    expect(progress).not.toHaveAttribute("value");

    server.check = { json: { ...example("verifyAudit"), lines: 12_000 } };
    const [refresh] = screen.getAllByRole("button", { name: "Refresh" });
    act(() => refresh?.click());
    await pass(1);
    expect(screen.getByText(/^12,000 of 48,213 lines when it was last asked/)).toBeInTheDocument();
    expect(screen.getByText("24%")).toBeInTheDocument();
    const looks = () =>
      asked.filter((it) => it.method === "GET" && it.path.endsWith("/verification")).length;
    const before = looks();
    await pass(120);
    expect(looks()).toBe(before);

    server.check = { json: verification };
    server.status.under_way = [];
    await pass(120);
    expect(screen.getByText("The whole chain fits")).toBeInTheDocument();
    expect(looks()).toBe(before + 1);
  });
});

test("where there are several tenants each line says its own, its links have it, and it is a filter", async () => {
  const [first, ...rest] = lines.items;
  if (first === undefined) throw new Error("The example has no line.");
  const ofAcme = page({ items: [{ ...first, tenant: "acme" }, ...rest] });
  serve({ [audit]: ofAcme, [`${audit}?tenant=acme`]: ofAcme });
  render(<AuditScreen />, { at: "/audit" });
  const line = await lineOf("console: getObject");
  await userEvent.click(line.getByText("console: getObject"));
  expect(line.getByText("Tenant: acme")).toBeInTheDocument();
  expect(await line.findByRole("link", { name: /^91b2e7d4/ })).toHaveAttribute(
    "href",
    "/objects/91b2e7d4-05fa-4f63-b1c8-7d2e9a604f13?tenant=acme",
  );
  expect((await lineOf("journal: Destroy")).getByText("Tenant: default")).toBeInTheDocument();
  await userEvent.type(screen.getByRole("combobox", { name: "Tenant" }), "acme");
  await userEvent.click(screen.getByRole("button", { name: "Search" }));
  expect(where()).toBe("/audit?tenant=acme");
});

test("when a check ends the end of the chain is asked for again", async () => {
  vi.useFakeTimers({ shouldAdvanceTime: true });
  const { asked, server } = drawChain();
  const ends = () => asked.filter(({ path }) => path.endsWith("/chain")).length;
  await screen.findByText("The whole chain fits");
  expect(ends()).toBe(1);
  server.status = { ...server.status, under_way: ["audit_verification"] };
  await userEvent.click(screen.getByRole("button", { name: "Check the whole chain" }));
  await act(() => vi.advanceTimersByTimeAsync(16_000));
  expect(ends()).toBe(1);
  server.status = { ...server.status, under_way: [] };
  await act(() => vi.advanceTimersByTimeAsync(16_000));
  expect(ends()).toBe(2);
  vi.useRealTimers();
});

test("what makes a user names no object, and an address with a wrong date says so", async () => {
  const [line] = lines.items;
  const made = { ...line, operation: "CreateUser", object: "user-7" };
  serve({ [audit]: page({ items: [made as never], next: null }) });
  render(<AuditScreen />, { at: "/audit?from=yesterday&result=good" });
  expect(await screen.findByText(/it is left out: result=good, from=yesterday$/)).toBeVisible();
  await userEvent.click(await screen.findByText("CreateUser"));
  expect((await screen.findAllByText("user-7")).length).toBeGreaterThan(0);
  expect(screen.queryByRole("link", { name: /user-7/ })).toBeNull();
});
