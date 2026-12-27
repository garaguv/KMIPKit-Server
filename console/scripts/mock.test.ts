// @vitest-environment node
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { afterAll, expect, test } from "vitest";

import { mockServer } from "./mock.ts";

const examples = mkdtempSync(join(tmpdir(), "examples-"));
afterAll(() => {
  rmSync(examples, { recursive: true });
});
mkdirSync(join(examples, "v1/objects/_id"), { recursive: true });
const write = (name: string) => {
  writeFileSync(join(examples, name), JSON.stringify({ name }));
};
write("v1/objects.GET.json");
write("v1/objects/_id.GET.json");
write("v1/objects/_id/links.GET.json");
write("v1/objects/count.GET.json");
write("v1/adoption.POST.json");

const signedIn = () => {
  const server = mockServer(examples);
  server("POST", "/api/v1/session", { user: "ana", password: "x" });
  return server;
};

test("a path is answered with its example, and a name with _ stands for any value", () => {
  const server = signedIn();
  for (const [path, name] of [
    ["/api/v1/objects", "v1/objects.GET.json"],
    ["/api/v1/objects/1234", "v1/objects/_id.GET.json"],
    ["/api/v1/objects/count", "v1/objects/count.GET.json"],
    ["/api/v1/objects/1234/links", "v1/objects/_id/links.GET.json"],
  ] as const) {
    expect(server("GET", path)).toEqual({ status: 200, body: { name } });
  }
  expect(server("POST", "/api/v1/adoption").status).toBe(202);
  for (const path of ["/api/v1/nothing", "/api/v1/objects/1/2/3", "/api/v1/../../package"]) {
    expect(server("GET", path).status, path).toBe(404);
  }
  expect(server("DELETE", "/api/v1/objects/1234").status).toBe(404);
  expect(mockServer(join(examples, "none"))("GET", "/api/v1/objects").status).toBe(401);
});

test("it starts with nobody signed in, and signing out goes back there", () => {
  const server = mockServer(examples);
  expect(server("GET", "/api/v1/session")).toMatchObject({
    status: 401,
    body: { code: "not_signed_in", product: { name: "Example KMS" } },
  });
  expect(server("GET", "/api/v1/objects").status).toBe(401);
  expect(server("POST", "/api/v1/session", { user: "ana" })).toMatchObject({
    status: 200,
    body: { user: { name: "ana" }, may: ["look"] },
  });
  expect(server("GET", "/api/v1/session").status).toBe(200);
  expect(server("DELETE", "/api/v1/session")).toEqual({ status: 204 });
  expect(server("GET", "/api/v1/session").status).toBe(401);
});

test("three users do not get in, each for a reason", () => {
  const server = mockServer(examples);
  const signIn = (user: string) => server("POST", "/api/v1/session", { user });
  expect(signIn("wrong")).toMatchObject({ status: 401, body: { code: "wrong_user_or_password" } });
  expect(signIn("slow")).toMatchObject({ status: 429, retryAfter: 30 });
  expect(signIn("down")).toMatchObject({ status: 503, body: { code: "catalogue_unavailable" } });
  expect(server("GET", "/api/v1/session").status).toBe(401);
});
