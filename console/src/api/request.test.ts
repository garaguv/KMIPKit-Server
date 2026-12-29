import { expect, test, vi } from "vitest";

import { headersOfTheContract, notYet, serve } from "#test";

import { ApiError, isThere, request, whenSignedOut, whenSilent } from "./request";
import { calls } from "./schema";

const failure = async (asked: Promise<unknown>) => {
  const error = await asked.then(
    () => undefined,
    (it: unknown) => it,
  );
  expect(error).toBeInstanceOf(ApiError);
  return error as ApiError;
};

type Method = Parameters<typeof request>[0];

test.each(Object.entries(headersOfTheContract))(
  "a %s sends the headers that the server is tried with, with a body or without",
  async (method, expected) => {
    const asked = serve({ [`${method} /api/v1/nodes`]: { json: ["node-1"] } });
    expect(await request(method as Method, "/api/v1/nodes")).toEqual(["node-1"]);
    if (method !== "GET") await request(method as Method, "/api/v1/nodes", { body: { a: 1 } });
    for (const { headers } of asked)
      expect(Object.fromEntries(headers)).toEqual(Object.fromEntries(new Headers(expected)));
    expect(asked.map(({ body }) => body)).toEqual(
      method === "GET" ? [undefined] : [undefined, { a: 1 }],
    );
  },
);

test("the server is tried with every method that the contract has", () => {
  const methods = new Set(Object.values(calls).map(([method]) => method));
  expect(Object.keys(headersOfTheContract).sort()).toEqual([...methods].sort());
});

test("what is done and answers nothing gives nothing", async () => {
  serve({ "DELETE /api/v1/session": { status: 204 } });
  expect(await request("DELETE", "/api/v1/session")).toBeUndefined();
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
      referrerPolicy: "same-origin",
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
  const error = await failure(request("POST", "/api/v1/configuration/change", { body: {} }));
  expect(error.problem?.errors).toEqual(errors);
  // Whoever shows only its message says it too.
  expect(error.message).toBe("limits.max_depth: must be a whole number from 1 to 128");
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

test("a call that the server does not have yet is another thing than what it does not have", async () => {
  serve({
    "GET /api/v1/adoption": notYet,
    "GET /api/v1/objects/7": { status: 404, code: "not_found", detail: "there is no such object" },
    "PUT /api/v1/adoption": notYet,
  });
  expect((await failure(request("GET", "/api/v1/adoption"))).code).toBe("no_such_call");
  expect((await failure(request("GET", "/api/v1/objects/7"))).code).toBe("not_found");
  const { signal } = new AbortController();
  expect(await isThere("/api/v1/adoption", signal)).toBe(false);
  expect(await isThere("/api/v1/comparison/run", signal)).toBe(true);
});

test("whoever asks how the server is does not wait as long as the rest, and is told when nobody answers another", async () => {
  vi.useFakeTimers();
  const listener = vi.fn();
  const stop = whenSilent(listener);
  // jsdom has its own clock for it.
  vi.spyOn(AbortSignal, "timeout").mockImplementation((time) => {
    const late = new AbortController();
    setTimeout(() => {
      late.abort();
    }, time);
    return late.signal;
  });
  vi.stubGlobal(
    "fetch",
    (_: string, { signal }: RequestInit) =>
      new Promise((__, reject) => {
        signal?.addEventListener("abort", () => {
          reject(new Error("late"));
        });
      }),
  );
  const status = failure(request("GET", "/api/v1/status"));
  await vi.advanceTimersByTimeAsync(10_000);
  expect((await status).code).toBe("timeout");
  expect(listener).not.toHaveBeenCalled();
  const nodes = failure(request("GET", "/api/v1/nodes"));
  await vi.advanceTimersByTimeAsync(30_000);
  expect((await nodes).code).toBe("timeout");
  expect(listener).toHaveBeenCalledOnce();
  stop();
  vi.restoreAllMocks();
  vi.useRealTimers();
});
