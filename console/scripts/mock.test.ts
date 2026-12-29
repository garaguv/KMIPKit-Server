// @vitest-environment node
import { afterEach, expect, test, vi } from "vitest";

import type { components } from "../src/api/schema.ts";
import { fitter } from "./check-contract.ts";
import { callsOf, codesOf, readContract } from "./contract.ts";
import { answerOf, least, mockServer } from "./mock.ts";
import { refuserOf } from "./requests.ts";

const contract = readContract();
const calls = callsOf(contract);
const ofTheSession = new Set(["getSession", "signIn", "signOut"]);

afterEach(() => {
  vi.useRealTimers();
});

const signedIn = () => {
  const server = mockServer(contract);
  server("POST", "/api/v1/session", { user: "ana", password: "x" });
  return server;
};
type Schemas = components["schemas"];
const at = (search: string) => `http://127.0.0.1:5173/objects?${search}`;

test("every call of the contract is answered with what fits it, and so is the least it can say", () => {
  const misfits = fitter(contract);
  expect(calls).toHaveLength(36);
  for (const { id, method, path, status, schema } of calls) {
    if (ofTheSession.has(id)) continue;
    for (const state of ["", "mock=none"]) {
      const name = id === "askKmip" ? "Encrypt" : "a%2Fb";
      const address = `/api/v1${path.replace(/\{\w+\}/, name)}`;
      const said = signedIn()(method, address, {}, at(state));
      expect(said.status, id).toBe(status);
      expect(misfits(schema ?? {}, said.body), `${id} ${state}`).toEqual([]);
    }
  }
});

test("what is of no call is not found", () => {
  const server = signedIn();
  for (const path of ["/api/v1/nothing", "/api/v1/objects/1/2/3", "/api/v1/../../package"])
    expect(server("GET", path).status, path).toBe(404);
  expect(server("DELETE", "/api/v1/objects/1234").status).toBe(404);
});

test("it starts with nobody signed in, and signing out goes back there", () => {
  const server = mockServer(contract);
  expect(server("GET", "/api/v1/session")).toMatchObject({
    status: 401,
    body: { code: "not_signed_in", product: { name: "KMIPKit-Server" } },
  });
  expect(server("GET", "/api/v1/objects").status).toBe(401);
  expect(server("POST", "/api/v1/session", { user: "ana" })).toMatchObject({
    status: 200,
    body: { user: { name: "ana" }, may: ["look", "change", "kmip"] },
  });
  expect(server("GET", "/api/v1/session").status).toBe(200);
  expect(server("DELETE", "/api/v1/session")).toEqual({ status: 204 });
  expect(server("GET", "/api/v1/session").status).toBe(401);
});

test("who may only look is refused what changes something, and KMIP", () => {
  const server = mockServer(contract);
  server("POST", "/api/v1/session", { user: "look", password: "x" });
  expect(server("GET", "/api/v1/objects").status).toBe(200);
  expect(server("POST", "/api/v1/comparison/run", {})).toMatchObject({
    status: 403,
    body: { code: "not_allowed" },
  });
  expect(server("GET", "/api/v1/kmip")).toMatchObject({ body: { code: "kmip_off" } });
});

test("three users do not get in, each for a reason", () => {
  const server = mockServer(contract);
  const signIn = (user: string) => server("POST", "/api/v1/session", { user });
  expect(signIn("wrong")).toMatchObject({ status: 401, body: { code: "wrong_user_or_password" } });
  expect(signIn("slow")).toMatchObject({ status: 429, retryAfter: 30 });
  expect(signIn("down")).toMatchObject({ status: 503, body: { code: "catalogue_unavailable" } });
  expect(server("GET", "/api/v1/session").status).toBe(401);
});

test("one user may only look", () => {
  const server = mockServer(contract);
  const body = { user: { name: "look" }, may: ["look"] };
  expect(server("POST", "/api/v1/session", { user: "look" })).toMatchObject({ status: 200, body });
  expect(server("GET", "/api/v1/session")).toMatchObject({ status: 200, body });
});

test("a configuration may have nothing wrong, and a change is done if it was asked for", () => {
  const server = signedIn();
  const validate = (search: string) =>
    server("POST", "/api/v1/configuration/validate", {}, at(search)).body;
  expect(validate("")).toMatchObject({ valid: false });
  expect(validate("mock=validateConfiguration:none")).toEqual({
    valid: true,
    errors: [],
    warnings: [],
    not_checked: [],
  });
  const change = (apply: boolean) => server("POST", "/api/v1/configuration/change", { apply }).body;
  expect(change(false)).toMatchObject({ applied: false });
  expect(change(true)).toMatchObject({ applied: true });
});

test("the metrics move from one answer to the next, and the counters never go back", () => {
  vi.useFakeTimers();
  const server = signedIn();
  const metrics = () => server("GET", "/api/v1/metrics").body as Schemas["Metrics"];
  const valuesOf = ({ items }: Schemas["Metrics"], name: string) =>
    items.flatMap((it) =>
      it.name === name && it.type !== "histogram" ? it.samples.map(({ value }) => value) : [],
    );
  const before = metrics();
  vi.advanceTimersByTime(15_000);
  const after = metrics();
  expect(Date.parse(after.at) - Date.parse(before.at)).toBe(15_000);
  const name = "kmipkit_requests_total";
  const [created = 0, , refused] = valuesOf(before, name);
  const [createdAfter = 0, , refusedAfter] = valuesOf(after, name);
  expect(createdAfter).toBeGreaterThan(created);
  expect(refusedAfter).toBe(refused);
  const open = "kmipkit_connections_open";
  expect(valuesOf(after, open)).not.toEqual(valuesOf(before, open));
  for (const it of after.items)
    expect(
      valuesOf(after, it.name).every(
        (value, nth) => it.type !== "counter" || value >= (valuesOf(before, it.name)[nth] ?? 0),
      ),
    ).toBe(true);
});

test("the address of the screen says in what state it is seen", () => {
  const server = signedIn();
  const objects = (search: string) => server("GET", "/api/v1/objects", undefined, at(search));
  expect(objects("state=Active&mock=none")).toMatchObject({ status: 200, body: { items: [] } });
  expect(objects("mock=slow").after).toBeGreaterThan(1);
  for (const [code, statuses] of codesOf(contract)) {
    const { status, body } = objects(`mock=${code}`);
    expect(statuses, code).toContain(status);
    expect(body, code).toMatchObject({ code, status });
  }

  // One call, and the rest as they are; or one apart from the rest.
  expect(objects("mock=listNodes:busy").status).toBe(200);
  expect(objects("mock=busy&mock=listObjects:none")).toMatchObject({ body: { items: [] } });
  // The session is as it was: without it no screen is seen.
  expect(server("GET", "/api/v1/session", undefined, at("mock=internal")).status).toBe(200);
  for (const wrong of ["empty", "listObject:none", "listObjects:empty"])
    expect(objects(`mock=${wrong}`), wrong).toMatchObject({ body: { code: "bad_request" } });
});

test("KMIP answers each operation with its example, or refuses it with a problem", () => {
  const server = signedIn();
  const send = (operation: string, search = "") =>
    server("POST", `/api/v1/kmip/operations/${operation}?version=3.0`, {}, at(search));
  expect(send("Create").body).toHaveProperty("UniqueIdentifier");
  expect(send("Encrypt").body).toHaveProperty("IVCounterNonce");
  for (const [why, status, reason] of [
    ["kmip_refused", 403, "PermissionDenied"],
    ["refused_not_found", 404, "ObjectNotFound"],
    ["refused_not_allowed", 403, "PermissionDenied"],
  ] as const)
    expect(send("Destroy", `mock=askKmip:${why}`), why).toMatchObject({
      status,
      body: { status, code: "kmip_refused", reason },
    });
  // What is no refusal is not one because it has a file.
  for (const wrong of ["mock=askKmip:refused_x", "mock=askKmip:Encrypt"])
    expect(send("Destroy", wrong), wrong).toMatchObject({ body: { code: "bad_request" } });
  for (const none of ["Paint", "refused_not_found", "..%2Fproblems%2Fbusy"])
    expect(send(none), none).toMatchObject({ status: 404, body: { code: "no_such_operation" } });
});

test("what is wrong in an operation of KMIP is said with its place", () => {
  const text = '{"ObjectType":"SymmetricKey","Attributes":{"CryptographicLength":"long"}}';
  const host = "127.0.0.1:5173";
  const headers = {
    host,
    origin: `http://${host}`,
    "content-type": "application/json",
    "x-kmipkit-console": "1",
  };
  const target = "/api/v1/kmip/operations/Create";
  const said = answerOf(signedIn(), refuserOf(contract), { method: "POST", target, headers, text });
  expect(said).toMatchObject({
    status: 400,
    body: { code: "bad_request", errors: [{ path: "Attributes.CryptographicLength" }] },
  });
});

test("what nobody asked for yet says so when there is none", () => {
  const { schema = {} } = calls.find(({ id }) => id === "getAuditVerification") ?? {};
  const { body } = signedIn()("GET", "/api/v1/audit/verification");
  expect(least(contract, schema, body)).toMatchObject({ state: "never", by: null, lines: 0 });
});

test("what takes long is under way for a while, and then it ended", () => {
  vi.useFakeTimers();
  const server = signedIn();
  const how = () => [
    (server("GET", "/api/v1/status").body as { under_way: string[] }).under_way,
    (server("GET", "/api/v1/comparison/run").body as { state: string }).state,
  ];
  expect(how()).toEqual([[], "done"]);
  server("POST", "/api/v1/comparison/run", {});
  expect(how()).toEqual([["comparison"], "running"]);
  vi.advanceTimersByTime(60_000);
  expect(how()).toEqual([[], "done"]);
  server("POST", "/api/v1/comparison/run", {});
  server("DELETE", "/api/v1/comparison/run");
  expect(how()).toEqual([[], "done"]);
});

test("an object is of the tenant that is asked for", () => {
  const server = signedIn();
  const tenantOf = (query: string) => server("GET", `/api/v1/objects/7${query}`).body;
  expect(tenantOf("")).toMatchObject({ tenant: "default" });
  expect(tenantOf("?tenant=acme")).toMatchObject({ tenant: "acme" });
});

test("whether there is a call is told as the real server tells it, and in its order", () => {
  const refuse = refuserOf(contract);
  const written = {
    host: "127.0.0.1:5173",
    origin: "http://127.0.0.1:5173",
    "content-type": "application/json",
    "x-kmipkit-console": "1",
  };
  const asks = (server: ReturnType<typeof mockServer>, path: string, more: object = {}) => {
    const sent = { method: "PUT", target: `/api/v1${path}`, headers: written, text: "{}", ...more };
    return (answerOf(server, refuse, sent).body as Schemas["Problem"]).code;
  };
  const here = signedIn();
  expect(asks(here, "/nothing")).toBe("no_such_call");
  expect(asks(here, "/adoption")).toBe("method_not_allowed");
  const referer = at("mock=adoptKeys:no_such_call");
  expect(asks(here, "/adoption", { headers: { ...written, referer } })).toBe("no_such_call");
  // Nobody looks at what comes with it.
  expect(asks(here, "/adoption", { text: "not JSON" })).toBe("method_not_allowed");
  expect(asks(here, "/session")).toBe("method_not_allowed");
  expect(asks(here, "/nothing", { method: "PATCH" })).toBe("method_not_allowed");
  // The checks of the door come before, and the path only for who has signed in.
  for (const missing of ["x-kmipkit-console", "origin"] as const)
    expect(asks(here, "/nothing", { headers: { ...written, [missing]: undefined } })).toBe(
      "not_from_the_console",
    );
  const stranger = mockServer(contract);
  for (const path of ["/nothing", "/adoption"]) expect(asks(stranger, path)).toBe("not_signed_in");
});
