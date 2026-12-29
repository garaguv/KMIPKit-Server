// The server of the development build and of `npm run preview`: it answers every call of the contract
// (api/openapi.yaml) with its example, and remembers in memory who signed in and what is under way. Nothing of
// it is in dist/.
//
// Signing in: any user and password get in, but the user `wrong` (401), `slow` (429) and `down` (503). The user `look`
// may only look.
//
// The other states of a screen are seen by writing them in its address, and the page knows nothing of it: the
// browser says in each request where it was made from. `/objects?mock=none`, `?mock=slow`, `?mock=not_found` or
// any other code of the contract, for all that the screen asks for; `?mock=runComparison:busy`, for one call.
// `?mock=validateConfiguration:none` is a configuration with nothing wrong, for what comes after it to be seen.
// `?mock=runComparison:no_such_call` is a server that has not that call.
// What KMIP refuses is no error of the call: `?mock=sendKmip:refused`, or any other of api/examples/kmip/.
import { readdirSync, readFileSync } from "node:fs";
import type { IncomingMessage, ServerResponse } from "node:http";
import { join } from "node:path";
import { setTimeout } from "node:timers/promises";

import type { Plugin } from "vite";

import type { components } from "../src/api/schema.ts";
import { kmipChild, type KmipItem } from "../src/lib/kmip.ts";
import {
  api,
  callsOf,
  codesOf,
  type Contract,
  nameOf,
  readContract,
  type Schema,
} from "./contract.ts";
import { refuserOf, type Sent } from "./requests.ts";

type Schemas = components["schemas"];
type Task = Schemas["Status"]["under_way"][number];

export interface Answer {
  status: number;
  /** What goes as JSON. Without it the answer is empty. */
  body?: unknown;
  retryAfter?: number;
  /** In how many seconds it is given. */
  after?: number;
}

/** How long what is slow takes, and what was asked for and takes long. The page asks for the status every 15 s. */
const slowSeconds = 5;
const taskSeconds = 20;

const tasks: Readonly<Record<string, Task>> = {
  "/adoption": "adoption",
  "/audit/verification": "audit_verification",
  "/comparison/run": "comparison",
};

/** The users that do not get in, and why. */
const refusedUsers: Readonly<Record<string, string>> = {
  down: "catalogue_unavailable",
  slow: "too_many_attempts",
  wrong: "wrong_user_or_password",
};

/** What the mock says of itself, in the place of what the example of a problem says. */
const mine = (detail: string) => ({ detail: detail as Schemas["Sentence"], errors: [] });

const read = (name: string): unknown =>
  JSON.parse(readFileSync(join(api, "examples", name), "utf8"));

function problem(code: string, other: Partial<Schemas["Problem"]> = {}): Answer {
  const body = read(`problems/${code}.json`) as Schemas["Problem"];
  return {
    status: body.status,
    body: { ...body, ...other },
    ...(code === "too_many_attempts" && { retryAfter: 30 }),
  };
}

/** An answer with nothing in it that its schema lets be missing: no item, `null`, and what nobody asked for yet. */
export function least(contract: Contract, schema: Schema, value: unknown): unknown {
  const { $ref, allOf, oneOf, type, properties } = schema;
  const inside = (one: Schema, of: unknown) => least(contract, one, of);
  if ($ref !== undefined) return inside(contract.components.schemas[nameOf($ref)] ?? {}, value);
  if (allOf !== undefined) return allOf.reduce<unknown>((so, one) => inside(one, so), value);
  if (type === "null" || type?.includes("null") === true) return null;
  if (oneOf?.some((one) => one.type === "null") === true) return null;
  if (type === "array") return [];
  if (type === "integer" && schema.minimum === 0) return 0;
  if (schema.enum?.includes("never") === true) return "never";
  if (properties === undefined) return value;
  return Object.fromEntries(
    Object.entries(value as object).map(([name, one]) => {
      const field = properties[name];
      return [name, field === undefined ? one : inside(field, one)];
    }),
  );
}

/**
 * The metrics of a server that works: each answer is of now, and has what was done since the one before. Those that are
 * nothing or almost, as what was refused, stay so.
 */
function movingMetrics() {
  let times = 0;
  let done = 0;
  return (example: Schemas["Metrics"]): Schemas["Metrics"] => {
    const some = (times++ * 7) % 11;
    done += some;
    const items = example.items.map((metric) => {
      if (metric.type === "histogram") return metric;
      const more = (value: number) => {
        if (metric.name === "kmipkit_connections_open") return value + some;
        return metric.type === "counter" && value > 100 ? value + done : value;
      };
      return { ...metric, samples: metric.samples.map((it) => ({ ...it, value: more(it.value) })) };
    });
    return { ...example, at: new Date().toISOString(), items };
  };
}

/** A server with nobody signed in. */
export function mockServer(contract = readContract()) {
  const calls = callsOf(contract).map((it) => ({
    ...it,
    fits: new RegExp(`^/api/v1${it.path.replaceAll(/\{\w+\}/g, "[^/]+")}$`),
    example: `v1${it.path.replaceAll(/\{(\w+)\}/g, "_$1")}`,
  }));
  const codes = codesOf(contract);
  /** The answers of KMIP by their name: that of each operation, and those that refuse it (`refused…`). */
  const kmipAnswers = new Map([
    ["Create", "v1/kmip.POST.json"],
    ...readdirSync(join(api, "examples", "kmip")).map(
      (file) => [file.replace(/\.json$/, ""), `kmip/${file}`] as const,
    ),
  ]);
  let user: string | undefined;
  const whole = read("v1/session.GET.json") as Schemas["Session"];
  const may = (): Schemas["Session"]["may"] => (user === "look" ? ["look"] : whole.may);
  const metrics = movingMetrics();
  /** What is under way, and when it ends. */
  const ends = new Map<Task, number>();
  const isUnderWay = (task: Task) => (ends.get(task) ?? 0) > Date.now();

  /** What the address of the screen says of a call: of that one first, and of all if not. */
  function stateOf(id: string, screen: string | undefined) {
    const states = new URL(screen ?? "http://localhost").searchParams
      .getAll("mock")
      .map((it) => it.split(":"));
    const wrong = states.find(
      ([first = "", second]) => second !== undefined && !calls.some((it) => it.id === first),
    );
    if (wrong !== undefined) return wrong.join(":");
    const own = states.find(([first, second]) => second !== undefined && first === id);
    return own?.[1] ?? states.find(([, second]) => second === undefined)?.[0];
  }

  function session(method: string, body: unknown): Answer {
    if (method === "DELETE") {
      user = undefined;
      return { status: 204 };
    }
    if (method === "POST") {
      const asked = (body as Partial<Schemas["Credentials"]> | undefined)?.user ?? "";
      const code = refusedUsers[asked];
      if (code !== undefined) return problem(code);
      user = asked;
    }
    if (user === undefined) return problem("not_signed_in");
    return { status: 200, body: { ...whole, user: { name: user }, may: may() } };
  }

  /** An example with what is not always the same. */
  function ofNow(id: string, example: unknown, asked: unknown, query: URLSearchParams): unknown {
    switch (id) {
      // The same identifier may be of an object in each tenant.
      case "getObject":
        return {
          ...(example as Schemas["ObjectDetail"]),
          tenant: query.get("tenant") ?? "default",
        };
      case "changeConfiguration":
        return {
          ...(example as Schemas["ConfigurationChanged"]),
          applied: (asked as Partial<Schemas["ConfigurationChange"]> | undefined)?.apply === true,
        };
      case "getMetrics":
        return metrics(example as Schemas["Metrics"]);
      case "getStatus":
        return {
          ...(example as Schemas["Status"]),
          under_way: Object.values(tasks).filter(isUnderWay),
        };
      default:
        return example;
    }
  }

  const answers = (method: string, target: string, body?: unknown, screen?: string): Answer => {
    const [path = "", query] = target.split("?");
    if (path === "/api/v1/session") return session(method, body);
    if (user === undefined) return problem("not_signed_in");
    const call = calls.find((it) => it.method === method && it.fits.test(path));
    // The page asks with it whether there is something at a path.
    const isNotYet = calls.some(
      (it) => it.fits.test(path) && stateOf(it.id, screen) === "no_such_call",
    );
    if (isNotYet) return problem("no_such_call");
    if (method === "PUT") return problem("method_not_allowed");
    if (call === undefined)
      return problem("no_such_call", mine(`The contract has no call ${method} ${path}.`));

    const needed = call.call["x-permission"] as Schemas["Session"]["may"][number];
    if (!may().includes(needed)) return problem(needed === "kmip" ? "kmip_off" : "not_allowed");

    const state = stateOf(call.id, screen) ?? "";
    if (codes.has(state)) return problem(state);
    const refusal =
      call.id === "sendKmip" && state.startsWith("refused") ? kmipAnswers.get(state) : undefined;
    if (!["", "none", "slow"].includes(state) && refusal === undefined)
      return problem(
        "bad_request",
        mine(
          `The mock has no state ${state}: none, slow, a code of the contract, or one of them for a call, as listObjects:none.`,
        ),
      );

    const task = tasks[call.path];
    if (task !== undefined && method === "POST") ends.set(task, Date.now() + taskSeconds * 1000);
    if (task !== undefined && method === "DELETE") ends.delete(task);
    // While it is under way, it is as when it began.
    const as = task !== undefined && method === "GET" && isUnderWay(task) ? "POST" : method;
    let file = `${call.example}.${as}.json`;
    if (call.id === "sendKmip") {
      const operation = kmipChild(body as KmipItem | undefined, "BatchItem", "Operation")?.value;
      const name = typeof operation === "string" ? operation : "";
      const own = refusal ?? kmipAnswers.get(name);
      if (own === undefined)
        return problem("bad_request", mine(`The mock has no answer of KMIP to ${name}.`));
      file = own;
    }
    const answer = ofNow(call.id, read(file), body, new URLSearchParams(query));
    const nothing = () => ({
      ...(least(contract, call.schema ?? {}, answer) as object),
      ...(call.id === "validateConfiguration" && { valid: true }),
    });
    return {
      status: call.status,
      body: state === "none" ? nothing() : answer,
      ...(state === "slow" && { after: slowSeconds }),
    };
  };
  return Object.assign(answers, { isSignedIn: () => user !== undefined });
}

/** What a request is answered, as it came: refused as the real server refuses it, or by the examples. */
export function answerOf(
  server: ReturnType<typeof mockServer>,
  refuse: ReturnType<typeof refuserOf>,
  sent: Sent,
): Answer {
  const { method, target, headers, text } = sent;
  const refusal = refuse(sent, server.isSignedIn());
  if (refusal !== undefined) return problem(refusal.code, mine(refusal.detail));
  const body: unknown = text === "" || method === "PUT" ? undefined : JSON.parse(text);
  return server(method, target, body, headers.referer as string | undefined);
}

async function answer(
  {
    server,
    refuse,
  }: { server: ReturnType<typeof mockServer>; refuse: ReturnType<typeof refuserOf> },
  request: IncomingMessage,
  response: ServerResponse,
) {
  const parts: Buffer[] = [];
  for await (const part of request) parts.push(part as Buffer);
  const text = Buffer.concat(parts).toString("utf8");
  const { method = "GET", url: target = "/", headers } = request;
  const said = answerOf(server, refuse, { method, target, headers, text });
  if (said.after !== undefined) await setTimeout(said.after * 1000);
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

export function mock(): Plugin {
  const middleware = () => {
    const contract = readContract();
    const both = { server: mockServer(contract), refuse: refuserOf(contract) };
    return (
      request: IncomingMessage,
      response: ServerResponse,
      next: (error?: unknown) => void,
    ) => {
      if (request.url?.startsWith("/api/") === true) answer(both, request, response).catch(next);
      else next();
    };
  };
  return {
    name: "mock-of-the-server",
    apply: (_, { command, isPreview }) => command === "serve" || isPreview === true,
    configureServer: ({ middlewares }) => {
      middlewares.use(middleware());
    },
    configurePreviewServer: ({ middlewares }) => {
      middlewares.use(middleware());
    },
  };
}
