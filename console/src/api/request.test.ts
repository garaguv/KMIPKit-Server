import { expect, test, vi } from "vitest";

import { serve } from "#test";

import { ApiError, request, whenSignedOut } from "./request";

const failure = async (asked: Promise<unknown>) => {
  const error = await asked.then(
    () => undefined,
    (it: unknown) => it,
  );
  expect(error).toBeInstanceOf(ApiError);
  return error as ApiError;
};

test("every call has the header of the console, and JSON when it carries something", async () => {
  const asked = serve({
    "GET /api/v1/nodes": { json: ["node-1"] },
    "POST /api/v1/configuration/validate": { json: { valid: true } },
    "DELETE /api/v1/session": { status: 204 },
  });
  expect(await request("GET", "/api/v1/nodes")).toEqual(["node-1"]);
  await request("POST", "/api/v1/configuration/validate", { body: { text: "a: 1" } });
  expect(await request("DELETE", "/api/v1/session")).toBeUndefined();
  expect(asked.map(({ headers }) => headers.get("X-KMIPKit-Console"))).toEqual(["1", "1", "1"]);
  expect(asked.map(({ headers }) => headers.get("Content-Type"))).toEqual([
    null,
    "application/json",
    null,
  ]);
  expect(asked[1]?.body).toEqual({ text: "a: 1" });
});

test("it asks only this server, with the cookie that the browser has and the page does not see", async () => {
  const fetch = vi.fn(() => Promise.resolve(Response.json({})));
  vi.stubGlobal("fetch", fetch);
  await request("GET", "/api/v1/nodes");
  expect(fetch).toHaveBeenCalledWith(
    "/api/v1/nodes",
    expect.objectContaining({
      credentials: "same-origin",
      mode: "same-origin",
      redirect: "error",
      cache: "no-store",
    }),
  );
});

test("a problem is an ApiError with its status, its code and its text", async () => {
  serve({
    "GET /api/v1/objects": {
      status: 503,
      code: "catalogue_unavailable",
      detail: "The catalogue does not answer.",
      retryAfter: 30,
    },
  });
  expect(await failure(request("GET", "/api/v1/objects"))).toMatchObject({
    status: 503,
    code: "catalogue_unavailable",
    message: "The catalogue does not answer.",
    retryAfter: 30,
  });
});

test("what is wrong in what was sent, and where, comes whole", async () => {
  const errors = [{ path: "limits.max_depth", why: "must be a whole number from 1 to 128" }];
  serve({
    "POST /api/v1/configuration/change": { status: 422, code: "configuration_invalid", errors },
  });
  const { problem } = await failure(request("POST", "/api/v1/configuration/change", { body: {} }));
  expect(problem?.errors).toEqual(errors);
});

test("what is not an answer of the server says so", async () => {
  vi.stubGlobal("fetch", () => Promise.reject(new TypeError("Failed to fetch")));
  expect(await failure(request("GET", "/api/v1/nodes"))).toMatchObject({ code: "unreachable" });
  for (const response of [
    new Response("<h1>Bad gateway</h1>", { status: 502, headers: { "Content-Type": "text/html" } }),
    new Response("<h1>Welcome</h1>", { headers: { "Content-Type": "text/html" } }),
    new Response("{", { headers: { "Content-Type": "application/json" } }),
    new Response("{}", {
      status: 502,
      headers: { "Content-Type": "application/problem+json" },
    }),
  ]) {
    vi.stubGlobal("fetch", () => Promise.resolve(response));
    const error = await failure(request("GET", "/api/v1/nodes"));
    expect(error.code).toBe("unexpected_answer");
    expect(error.message).toMatch(/^HTTP \d+$/);
  }
});

test("whoever does not want the answer any more is not told of a failure", async () => {
  const asked = new AbortController();
  asked.abort();
  vi.stubGlobal("fetch", (_: string, { signal }: RequestInit) => {
    signal?.throwIfAborted();
  });
  await expect(
    request("GET", "/api/v1/nodes", { signal: asked.signal }),
  ).rejects.not.toBeInstanceOf(ApiError);
});

test("only not_signed_in tells that nobody is signed in", async () => {
  const listener = vi.fn();
  const stop = whenSignedOut(listener);
  serve({
    "GET /api/v1/nodes": { status: 401, code: "not_signed_in" },
    "POST /api/v1/session": { status: 401, code: "wrong_user_or_password" },
  });
  await failure(request("POST", "/api/v1/session"));
  expect(listener).not.toHaveBeenCalled();
  await failure(request("GET", "/api/v1/nodes"));
  expect(listener).toHaveBeenCalledOnce();
  stop();
  await failure(request("GET", "/api/v1/nodes"));
  expect(listener).toHaveBeenCalledOnce();
});
