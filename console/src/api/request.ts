import type { components } from "./schema";

/** A path of the API. */
export type ApiPath = `/api/v1/${string}`;

type Schemas = components["schemas"];

/**
 * What the server answers when it does not do something: `application/problem+json` (RFC 9457). `errors` says
 * what is wrong and where, and `product` is there with `not_signed_in`.
 */
export type Problem = Schemas["Problem"] & Partial<Pick<Schemas["SignedOut"], "product">>;

/**
 * Every way in which a call ends badly. Its message is what the server says, in English, and may be empty:
 * what is shown is what `useFailureText` of #i18n makes of it, by its code.
 */
export class ApiError extends Error {
  override readonly name = "ApiError";
  /** That of HTTP, or 0 if there was no answer. */
  readonly status: number;
  /** That of the server, or `not_yet`, `unreachable`, `timeout` or `unexpected_answer`, which are of the console. */
  readonly code: string;
  /** What the server said, whole. There is none if it was not the server. */
  readonly problem: Problem | undefined;
  /** In how many seconds it is worth trying again, if the server says it. */
  readonly retryAfter: number | undefined;

  constructor(status: number, code: string, message = "", problem?: Problem, retryAfter?: number) {
    super(message);
    this.status = status;
    this.code = code;
    this.problem = problem;
    this.retryAfter = retryAfter;
  }
}

/** A server that says nothing in this time is as one that is not there. */
const timeoutMs = 30_000;
/** How the server is, which is always in sight, is not said to be as before for so long. */
const statusPath: ApiPath = "/api/v1/status";
const statusTimeoutMs = 10_000;

const listeners = new Set<() => void>();
const silences = new Set<() => void>();

/** Calls `listener` each time that nobody answers, whatever was asked but the status. Gives how to stop. */
export function whenSilent(listener: () => void): () => void {
  silences.add(listener);
  return () => {
    silences.delete(listener);
  };
}

/**
 * The code of a problem. One that says that the server has no such call is another thing than an object that it does not
 * have: the contract has the call, and this server does not do it yet. This is the only place where it is told apart.
 *
 * shortcut: it is known by its words, until the contract gives it a code of its own.
 */
const codeOf = (code: string, detail = "") =>
  code === "not_found" && /no such call/i.test(detail) ? "not_yet" : code;

/** What an `ApiError` says besides its code: the sentence of the server, and what is wrong with each thing that it names. */
const messageOf = ({ detail, errors = [] }: Partial<Problem>) => {
  const each = errors.map(({ path, why }) => (path === null ? why : `${path}: ${why}`));
  return [detail, each.join("; ")].filter(Boolean).join(": ");
};

/** Calls `listener` each time the server says that nobody is signed in, whatever was asked. Gives how to stop. */
export function whenSignedOut(listener: () => void): () => void {
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}

export interface RequestOptions {
  /** What goes as JSON. */
  body?: unknown;
  signal?: AbortSignal | undefined;
}

/**
 * The one way of asking the server something. The browser sends the certificate and the cookie of the
 * session by itself; the page sees neither.
 */
export async function request<Result>(
  method: "GET" | "POST" | "PUT" | "DELETE",
  path: ApiPath,
  { body, signal }: RequestOptions = {},
): Promise<Result> {
  const timeout = AbortSignal.timeout(path === statusPath ? statusTimeoutMs : timeoutMs);
  let response: Response;
  let text: string;
  try {
    response = await fetch(path, {
      method,
      // Those of api/headers.json, which the tests of the server send too.
      headers: {
        Accept: "application/json, application/problem+json",
        "X-KMIPKit-Console": "1",
        // With nothing to carry too: the server refuses what is not a look without it.
        ...(method === "GET" ? {} : { "Content-Type": "application/json" }),
      },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
      cache: "no-store",
      credentials: "same-origin",
      mode: "same-origin",
      // The page is given with `no-referrer`, and with it a browser says `Origin: null` in what is not a look (the Fetch
      // standard, "append a request Origin header"): the server would refuse even who signs in.
      referrerPolicy: "same-origin",
      redirect: "error",
      signal: signal === undefined ? timeout : AbortSignal.any([signal, timeout]),
    });
    text = await response.text();
  } catch (error) {
    // Whoever asked does not want it any more: it is not a failure of the server.
    if (signal?.aborted === true) throw error;
    if (path !== statusPath)
      silences.forEach((listener) => {
        listener();
      });
    if (timeout.aborted) {
      throw new ApiError(0, "timeout");
    }
    throw new ApiError(0, "unreachable");
  }

  const type = response.headers.get("Content-Type")?.split(";")[0]?.trim();
  if (response.ok) {
    if (response.status === 204) return undefined as Result;
    if (type === "application/json") return parse(text, response.status) as Result;
    throw unexpected(response.status);
  }
  if (type !== "application/problem+json") throw unexpected(response.status);
  const problem = parse(text, response.status) as Partial<Problem>;
  const { code, detail } = problem;
  if (code === undefined) throw unexpected(response.status);
  if (code === "not_signed_in")
    listeners.forEach((listener) => {
      listener();
    });
  const retryAfter = Number(response.headers.get("Retry-After") ?? NaN);
  throw new ApiError(
    response.status,
    codeOf(code, detail),
    messageOf(problem),
    problem as Problem,
    Number.isFinite(retryAfter) ? retryAfter : undefined,
  );
}

/**
 * Whether the server has what is at a path, with a method that nothing in the contract has: it is refused with nothing done
 * and no line in the audit trail, and how says whether there is something there.
 */
export async function isThere(path: ApiPath, signal: AbortSignal): Promise<boolean> {
  try {
    await request("PUT", path, { body: {}, signal });
  } catch (error) {
    if (!(error instanceof ApiError) || error.status === 0) throw error;
    return error.code !== "not_yet";
  }
  return true;
}

/** Something between the page and the server answers for it, or it is not the server. */
const unexpected = (status: number) => new ApiError(status, "unexpected_answer", `HTTP ${status}`);

function parse(text: string, status: number): unknown {
  try {
    return JSON.parse(text);
  } catch {
    throw unexpected(status);
  }
}
