// @vitest-environment node
import { afterEach, expect, test, vi } from "vitest";

import { fitter } from "./check-contract.ts";
import { callsOf, codesOf, readContract } from "./contract.ts";
import { least, mockServer } from "./mock.ts";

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
const at = (search: string) => `http://127.0.0.1:5173/objects?${search}`;

test("every call of the contract is answered with what fits it, and so is the least it can say", () => {
  const misfits = fitter(contract);
  expect(calls).toHaveLength(36);
  for (const { id, method, path, status, schema } of calls) {
    if (ofTheSession.has(id)) continue;
    for (const state of ["", "mock=none"]) {
      const said = signedIn()(method, `/api/v1${path.replace(/\{\w+\}/, "a%2Fb")}`, {}, at(state));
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

test("three users do not get in, each for a reason", () => {
  const server = mockServer(contract);
  const signIn = (user: string) => server("POST", "/api/v1/session", { user });
  expect(signIn("wrong")).toMatchObject({ status: 401, body: { code: "wrong_user_or_password" } });
  expect(signIn("slow")).toMatchObject({ status: 429, retryAfter: 30 });
  expect(signIn("down")).toMatchObject({ status: 503, body: { code: "catalogue_unavailable" } });
  expect(server("GET", "/api/v1/session").status).toBe(401);
});

test("the address of the screen says in what state it is seen", () => {
  const server = signedIn();
  const objects = (search: string) => server("GET", "/api/v1/objects", undefined, at(search));
  expect(objects("state=Active&mock=none")).toMatchObject({ status: 200, body: { items: [] } });
  expect(objects("mock=slow").after).toBeGreaterThan(1);
  for (const [code, status] of codesOf(contract))
    expect(objects(`mock=${code}`), code).toMatchObject({ status, body: { code, status } });

  // One call, and the rest as they are; or one apart from the rest.
  expect(objects("mock=listNodes:busy").status).toBe(200);
  expect(objects("mock=busy&mock=listObjects:none")).toMatchObject({ body: { items: [] } });
  // The session is as it was: without it no screen is seen.
  expect(server("GET", "/api/v1/session", undefined, at("mock=internal")).status).toBe(200);
  for (const wrong of ["empty", "listObject:none", "listObjects:empty"])
    expect(objects(`mock=${wrong}`), wrong).toMatchObject({ body: { code: "bad_request" } });
});

test("KMIP may refuse what it is asked, and that is no error of the call", () => {
  const server = signedIn();
  const send = (search: string) =>
    JSON.stringify(
      server("POST", "/api/v1/kmip", { tag: "RequestMessage", value: [] }, at(search)),
    );
  expect(send("")).toContain('"Success"');
  expect(send("mock=sendKmip:refused")).toMatch(/^\{"status":200,.*"PermissionDenied"/);
  expect(send("mock=refused")).toMatch(/^\{"status":200,.*"PermissionDenied"/);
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
