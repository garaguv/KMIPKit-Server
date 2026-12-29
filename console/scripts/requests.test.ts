// @vitest-environment node
import { expect, test, vi } from "vitest";

import { api as page, type Call, type Schemas } from "../src/api/calls.ts";
import { calls } from "../src/api/schema.ts";
import { kmipRequest } from "../src/lib/kmip.ts";
import { readTexts } from "./check-contract.ts";
import { refuserOf, type Sent } from "./requests.ts";

const refuse = refuserOf();
const { examples } = readTexts();
const example = (name: string) => JSON.parse(examples.get(`v1/${name}.json`) ?? "null") as unknown;

const { version, configuration } = example("configuration.GET") as Schemas["Configuration"];
const { asked } = example("adoption.GET") as Schemas["Adoption"];
const kmip = example("kmip/description.GET") as Schemas["KmipDescription"];

/** What the page gives to each call that takes something. */
const given: Partial<Record<Call, object>> = {
  adoptKeys: asked ?? {},
  changeConfiguration: { version, configuration, apply: true },
  describeKmip: { version: "3.0" },
  getClient: { name: "a client/of 100 %" },
  getObject: { id: "6f0c3a52?x=1&y#z" },
  listAuditLines: { operation: "Get Attributes", user: "a+b&c", result: "failed", cursor: "x/y=" },
  listKmipUsers: { name: "app", limit: 200 },
  listObjects: {
    state: "Active",
    length: 256,
    key_gone: true,
    usage: "Encrypt|Decrypt",
    owner: "",
  },
  listTickets: { name: "ñ" },
  sendKmip: kmipRequest(kmip, "Destroy", { UniqueIdentifier: "6f0c3a52" }),
  signIn: { user: "vera", password: "a password" },
  validateConfiguration: { version, configuration },
};

test.each(Object.keys(calls) as Call[])(
  "what the page sends for %s is what the contract asks",
  async (id) => {
    const sent: Sent[] = [];
    vi.stubGlobal("fetch", (target: string, init: RequestInit) => {
      const { method = "GET", headers, body, mode = "cors" } = init;
      const own = Object.fromEntries(new Headers(headers));
      // What a browser adds, and no page can write: of the origin, as the Fetch standard says. The policy of the page is
      // that of the server (vite.config.ts), unless the request has its own.
      const { referrerPolicy: policy = "no-referrer" } = init;
      const isHidden = mode !== "cors" && policy === "no-referrer";
      const added = {
        host: "127.0.0.1:5173",
        "sec-fetch-site": "same-origin",
        ...(method !== "GET" && { origin: isHidden ? "null" : "http://127.0.0.1:5173" }),
      };
      sent.push({
        method,
        target,
        headers: { ...own, ...added },
        text: typeof body === "string" ? body : "",
      });
      return Promise.resolve(Response.json({}));
    });
    await (page[id] as (input: object) => Promise<unknown>)(given[id] ?? {});
    expect(sent.map((it) => refuse(it))).toEqual([undefined]);
  },
);

const look: Sent = {
  method: "GET",
  target: "/api/v1/objects",
  headers: { host: "127.0.0.1:5173", "x-kmipkit-console": "1", "sec-fetch-site": "same-origin" },
  text: "",
};
const change: Sent = {
  method: "POST",
  target: "/api/v1/comparison/run",
  headers: {
    ...look.headers,
    origin: "http://127.0.0.1:5173",
    "content-type": "application/json",
  },
  text: "{}",
};
const without = ({ headers, ...sent }: Sent, name: string, value?: string): Sent => ({
  ...sent,
  headers: { ...headers, [name]: value },
});
const credentials = { user: "a", password: "b" };

test.each<[string, Sent, string]>([
  ["no header of the console", without(look, "x-kmipkit-console"), "not_from_the_console"],
  ["another site", without(look, "sec-fetch-site", "cross-site"), "not_from_the_console"],
  ["no origin", without(change, "origin"), "not_from_the_console"],
  ["another origin", without(change, "origin", "http://a.example"), "not_from_the_console"],
  ["no type of what is sent", without(change, "content-type"), "not_json"],
  [
    "a sign-out that does not say its type",
    { ...without(change, "content-type"), method: "DELETE", target: "/api/v1/session", text: "" },
    "not_json",
  ],
  ["another type", without(change, "content-type", "text/plain"), "not_json"],
  ["more than the server reads", { ...change, text: `"${"a".repeat(1_048_576)}"` }, "too_large"],
  ["a call that is not there", { ...look, target: "/api/v1/nothing" }, "no_such_call"],
  ["a method that a path has not", { ...change, target: "/api/v1/objects" }, "method_not_allowed"],
  ["a filter that is not one", { ...look, target: "/api/v1/objects?colour=red" }, "bad_request"],
  ["a filter with no value of its", { ...look, target: "/api/v1/objects?state=On" }, "bad_request"],
  ["a filter twice", { ...look, target: "/api/v1/objects?name=a&name=b" }, "bad_request"],
  ["an empty filter", { ...look, target: "/api/v1/objects?name=" }, "bad_request"],
  ["too large a page", { ...look, target: "/api/v1/objects?limit=201" }, "bad_request"],
  ["what cannot be decoded", { ...look, target: "/api/v1/objects?name=%E0%A4" }, "bad_request"],
  ["no version of KMIP", { ...look, target: "/api/v1/kmip/description" }, "bad_request"],
  ["what is built after", { ...change, target: "/api/v1/kmip?owner=app" }, "bad_request"],
  ["no body", { ...change, text: "" }, "bad_request"],
  ["a body that is not JSON", { ...change, text: "{" }, "bad_request"],
  ["a field that nobody knows", { ...change, text: '{"force":true}' }, "bad_request"],
  [
    "a password with something more",
    { ...change, target: "/api/v1/session", text: JSON.stringify({ ...credentials, may: [] }) },
    "bad_request",
  ],
  [
    "a body in a DELETE",
    { ...change, method: "DELETE", target: "/api/v1/comparison/run" },
    "bad_request",
  ],
])("it refuses %s", (_, sent, code) => {
  expect(refuse(sent)?.code).toBe(code);
});

test("a `+` of a query is a plus and never a space", () => {
  const said = (result: string) => refuse({ ...look, target: `/api/v1/audit?result=${result}` });
  expect(said("fai%6Ced")).toBeUndefined();
  expect(said("fai+led")?.code).toBe("bad_request");
});
