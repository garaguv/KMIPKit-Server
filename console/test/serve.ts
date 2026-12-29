import { vi } from "vitest";

/** What was asked and no test said the answer of. `setup.ts` looks at it after each test. */
export const unforeseen: string[] = [];

/** What the server answers in a test: a JSON, or a status with its problem. */
export type Said =
  | { json: unknown }
  | {
      status: number;
      code?: string;
      detail?: string;
      errors?: { path: string | null; why: string }[];
      reason?: string;
      retryAfter?: number;
      product?: { name: string };
    };

export interface Asked {
  method: string;
  path: string;
  headers: Headers;
  body: unknown;
}

function problemOf({ status, retryAfter, ...problem }: Exclude<Said, { json: unknown }>) {
  if (status === 204) return new Response(null, { status });
  return new Response(JSON.stringify({ type: "about:blank", status, ...problem }), {
    status,
    headers: {
      "Content-Type": "application/problem+json",
      ...(retryAfter === undefined ? {} : { "Retry-After": String(retryAfter) }),
    },
  });
}

/** What a server says of a call of the contract that it does not have yet. */
export const notYet: Said = { status: 404, code: "no_such_call", detail: "there is no such call" };

/**
 * Stands for the server: `{ "GET /api/v1/nodes": { json: [] } }`. An answer may be a function, to say
 * another thing each time, and may give a promise, to say it later. `*` at the end is any name there, with any query:
 * `POST /api/v1/kmip/operations/*`. What nobody foresaw fails the test. Gives the list of what was asked.
 */
export function serve(
  answers: Record<string, Said | ((asked: Asked) => Said | Promise<Said>)>,
): Asked[] {
  const all: Asked[] = [];
  vi.stubGlobal("fetch", async (path: string, init: RequestInit) => {
    const asked: Asked = {
      method: init.method ?? "GET",
      path,
      headers: new Headers(init.headers),
      body: typeof init.body === "string" ? JSON.parse(init.body) : undefined,
    };
    // Whether the server does a call, which it does unless a test says another thing.
    if (asked.method === "PUT" && answers[`PUT ${path}`] === undefined)
      return problemOf({ status: 405, code: "method_not_allowed" });
    if (asked.method !== "PUT") all.push(asked);
    const answer =
      answers[`${asked.method} ${path}`] ??
      answers[`${asked.method} ${path.replace(/[^/]*$/, "*")}`];
    if (answer === undefined) {
      unforeseen.push(`${asked.method} ${path}`);
      throw new Error("The test does not say what this call answers.");
    }
    const said = typeof answer === "function" ? await answer(asked) : answer;
    if ("json" in said) {
      return Response.json(said.json);
    }
    return problemOf(said);
  });
  return all;
}
