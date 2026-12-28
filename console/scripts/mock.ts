// The server of the development build and of `npm run preview`: it answers /api/ with the examples of the
// contract (api/examples/), and remembers in memory whether somebody signed in. Nothing of it is in dist/.
//
// An example is found by its path: v1/session.GET.json, v1/objects/_id.GET.json (a name that starts with
// `_` stands for any value). The query is not looked at.
//
// Signing in: any user and password get in, but the user `wrong` (401), `slow` (429) and `down` (503).
import { existsSync, readdirSync, readFileSync } from "node:fs";
import type { IncomingMessage, ServerResponse } from "node:http";
import { join } from "node:path";

import type { Plugin } from "vite";

export interface Answer {
  status: number;
  /** What goes as JSON. Without it the answer is empty. */
  body?: unknown;
  retryAfter?: number;
}

const problem = (
  status: number,
  code: string,
  title: string,
  detail: string,
  more = {},
): Answer => ({
  status,
  body: { type: "about:blank", title, status, code, detail, ...more },
});

/** The file of a path, looking at each folder for the name itself and then for the one that stands for any. */
function exampleOf(folder: string, method: string, path: string): string | undefined {
  const [name = "", ...rest] = path.split("/");
  if (!existsSync(folder)) return undefined;
  const names = readdirSync(folder);
  const ending = rest.length === 0 ? `.${method}.json` : "";
  const found =
    names.find((it) => it === name + ending) ??
    names.find(
      (it) => it.startsWith("_") && (ending === "" ? !it.includes(".") : it.endsWith(ending)),
    );
  if (found === undefined) return undefined;
  return rest.length === 0
    ? join(folder, found)
    : exampleOf(join(folder, found), method, rest.join("/"));
}

const read = (file: string): unknown => JSON.parse(readFileSync(file, "utf8"));

/** The session of a contract that has no examples yet. */
const session = {
  product: {
    name: "Example KMS",
    version: "0.0.0",
    built_on: "an example, with no server behind it",
  },
  client: { name: "administrator" },
  may: ["look"],
  notices: ["An example: no server answers here."],
  ends_in: { idle_seconds: 900, longest_seconds: 28800 },
};

/** What takes a while: the answer says that it began. */
const begun = new Set(
  ["audit/verification", "comparison/run", "adoption"].map((it) => `POST /api/v1/${it}`),
);

/** A server with nobody signed in. */
export function mockServer(examples: string) {
  let user: string | undefined;

  return (method: string, path: string, body?: unknown): Answer => {
    if (path === "/api/v1/session") {
      const example = exampleOf(examples, "GET", "v1/session");
      const whole = {
        ...session,
        ...(example === undefined ? {} : (read(example) as typeof session)),
      };
      if (method === "POST") {
        const asked = (body as { user?: string } | undefined)?.user ?? "";
        if (asked === "wrong") {
          return problem(
            401,
            "wrong_user_or_password",
            "Unauthorized",
            "The user or the password is wrong.",
          );
        }
        if (asked === "slow") {
          return {
            ...problem(
              429,
              "too_many_attempts",
              "Too Many Requests",
              "Too many attempts to sign in.",
            ),
            retryAfter: 30,
          };
        }
        if (asked === "down") {
          return problem(
            503,
            "catalogue_unavailable",
            "Service Unavailable",
            "The catalogue does not answer, and what cannot be audited is refused.",
          );
        }
        user = asked;
      }
      if (method === "DELETE") {
        user = undefined;
        return { status: 204 };
      }
      if (user !== undefined) return { status: 200, body: { ...whole, user: { name: user } } };
      return problem(401, "not_signed_in", "Unauthorized", "Nobody signed in.", {
        product: { name: whole.product.name },
      });
    }
    if (user === undefined)
      return problem(401, "not_signed_in", "Unauthorized", "Nobody signed in.");
    const file = exampleOf(examples, method, path.replace(/^\/api\//, ""));
    if (file === undefined) {
      return problem(
        404,
        "not_found",
        "Not Found",
        `The contract has no example of ${method} ${path}.`,
      );
    }
    return { status: begun.has(`${method} ${path}`) ? 202 : 200, body: read(file) };
  };
}

async function answer(
  server: ReturnType<typeof mockServer>,
  request: IncomingMessage,
  response: ServerResponse,
) {
  const parts: Buffer[] = [];
  for await (const part of request) parts.push(part as Buffer);
  const text = Buffer.concat(parts).toString("utf8");
  const path = new URL(request.url ?? "/", "http://localhost").pathname;
  const said =
    request.headers["x-kmipkit-console"] === "1"
      ? server(request.method ?? "GET", path, text === "" ? undefined : JSON.parse(text))
      : problem(403, "not_allowed", "Forbidden", "The header X-KMIPKit-Console is missing.");
  response.statusCode = said.status;
  response.setHeader("Cache-Control", "no-store");
  if (said.retryAfter !== undefined) response.setHeader("Retry-After", said.retryAfter);
  if (said.body === undefined) {
    response.end();
    return;
  }
  response.setHeader(
    "Content-Type",
    said.status < 400 ? "application/json" : "application/problem+json",
  );
  response.end(JSON.stringify(said.body));
}

export function mock(examples: string): Plugin {
  const server = mockServer(examples);
  const middleware = (
    request: IncomingMessage,
    response: ServerResponse,
    next: (error?: unknown) => void,
  ) => {
    if (request.url?.startsWith("/api/") === true) answer(server, request, response).catch(next);
    else next();
  };
  return {
    name: "mock-of-the-server",
    apply: (_, { command, isPreview }) => command === "serve" || isPreview === true,
    configureServer: ({ middlewares }) => {
      middlewares.use(middleware);
    },
    configurePreviewServer: ({ middlewares }) => {
      middlewares.use(middleware);
    },
  };
}
