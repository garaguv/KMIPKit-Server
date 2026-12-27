/** A path of the API. */
export type ApiPath = `/api/v1/${string}`;

/** What the server answers when it does not do something: `application/problem+json` (RFC 9457). */
export interface Problem {
  title?: string;
  /** Stable: what the code of the console looks at. */
  code?: string;
  /** For whoever reads it. */
  detail?: string;
  /** With `not_signed_in`: what the page calls itself before there is somebody. */
  product?: { name: string };
}

/** Every way in which a call ends badly. Its message is for whoever reads it. */
export class ApiError extends Error {
  override readonly name = "ApiError";
  /** That of HTTP, or 0 if there was no answer. */
  readonly status: number;
  /** That of the server, or `unreachable`, `timeout` or `unexpected_answer`, which are of the console. */
  readonly code: string;
  /** What the server said, whole. */
  readonly problem: Problem;
  /** In how many seconds it is worth trying again, if the server says it. */
  readonly retryAfter: number | undefined;

  constructor(
    status: number,
    code: string,
    message: string,
    problem: Problem = {},
    retryAfter?: number,
  ) {
    super(message);
    this.status = status;
    this.code = code;
    this.problem = problem;
    this.retryAfter = retryAfter;
  }
}

/** A server that says nothing in this time is as one that is not there. */
const timeoutMs = 30_000;

const listeners = new Set<() => void>();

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
  signal?: AbortSignal;
}

/**
 * The one way of asking the server something. The browser sends the certificate and the cookie of the
 * session by itself; the page sees neither.
 */
export async function request<Result>(
  method: "GET" | "POST" | "PUT" | "PATCH" | "DELETE",
  path: ApiPath,
  { body, signal }: RequestOptions = {},
): Promise<Result> {
  const timeout = AbortSignal.timeout(timeoutMs);
  let response: Response;
  let text: string;
  try {
    response = await fetch(path, {
      method,
      headers: {
        Accept: "application/json, application/problem+json",
        "X-KMIPKit-Console": "1",
        ...(body === undefined ? {} : { "Content-Type": "application/json" }),
      },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
      cache: "no-store",
      credentials: "same-origin",
      mode: "same-origin",
      redirect: "error",
      signal: signal === undefined ? timeout : AbortSignal.any([signal, timeout]),
    });
    text = await response.text();
  } catch (error) {
    // Whoever asked does not want it any more: it is not a failure of the server.
    if (signal?.aborted === true) throw error;
    if (timeout.aborted) {
      throw new ApiError(0, "timeout", "The server did not answer in time.");
    }
    throw new ApiError(0, "unreachable", "The server does not answer.");
  }

  const type = response.headers.get("Content-Type")?.split(";")[0]?.trim();
  if (response.ok) {
    if (response.status === 204) return undefined as Result;
    if (type === "application/json") return parse(text, response.status) as Result;
    throw unexpected(response.status);
  }
  if (type !== "application/problem+json") throw unexpected(response.status);
  const problem = parse(text, response.status) as Problem;
  const code = problem.code ?? "unexpected_answer";
  if (code === "not_signed_in")
    listeners.forEach((listener) => {
      listener();
    });
  const retryAfter = Number(response.headers.get("Retry-After") ?? NaN);
  throw new ApiError(
    response.status,
    code,
    problem.detail ?? problem.title ?? `The server answered ${response.status}.`,
    problem,
    Number.isFinite(retryAfter) ? retryAfter : undefined,
  );
}

/** Something between the page and the server answers for it, or it is not the server. */
const unexpected = (status: number) =>
  new ApiError(
    status,
    "unexpected_answer",
    `What answered (${status}) is not what the console expects.`,
  );

function parse(text: string, status: number): unknown {
  try {
    return JSON.parse(text);
  } catch {
    throw unexpected(status);
  }
}
