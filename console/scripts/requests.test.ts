// @vitest-environment node
import { expect, test, vi } from "vitest";

import { api as page, type Call, type Schemas } from "../src/api/calls.ts";
import { calls } from "../src/api/schema.ts";
import { readTexts } from "./check-contract.ts";
import { refuserOf, type Sent } from "./requests.ts";

const refuse = refuserOf();
const { examples } = readTexts();
const example = (name: string) => JSON.parse(examples.get(`v1/${name}.json`) ?? "null") as unknown;

const { version, configuration } = example("configuration.GET") as Schemas["Configuration"];
const { asked } = example("adoption.GET") as Schemas["Adoption"];

/** What the page gives to each call that takes something. */
const given: Partial<Record<Call, object>> = {
  adoptKeys: asked ?? {},
  askKmip: { operation: "Destroy", version: "2.1", body: { UniqueIdentifier: "6f0c3a52" } },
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
const ping = "/api/v1/kmip/operations/Ping";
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
  [
    "what is built after",
    { ...change, target: "/api/v1/kmip/operations/Ping?owner=app" },
    "bad_request",
  ],
  ["another version", { ...change, target: `${ping}?version=1.4` }, "bad_request"],
  ["an operation that is none", { ...change, target: `${ping}Pong` }, "no_such_operation"],
  ["fields that are no object", { ...change, target: ping, text: "[]" }, "bad_request"],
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

const attributes = { CryptographicAlgorithm: "AES", CryptographicLength: 256 };

test.each<[string, string, object, string | null]>([
  ["a field that the operation has not", "Ping", { Colour: "red" }, "Colour"],
  ["one that is missing", "Create", { ObjectType: "SymmetricKey" }, "Attributes"],
  ["no object of KMIP", "Register", { ObjectType: "OpaqueObject", Attributes: {} }, null],
  [
    "a value of another type",
    "Create",
    {
      ObjectType: "SymmetricKey",
      Attributes: { ...attributes, CryptographicLength: "256" },
    },
    "Attributes.CryptographicLength",
  ],
  [
    "a name that is not one of the enumeration",
    "Create",
    { ObjectType: "SymmetricKey", Attributes: { CryptographicAlgorithm: "AAES" } },
    "Attributes.CryptographicAlgorithm",
  ],
  [
    "a mask that is joined, as in a message",
    "Locate",
    { Attributes: { CryptographicUsageMask: "Encrypt|Decrypt" } },
    "Attributes.CryptographicUsageMask",
  ],
  ["one of several", "Locate", { Attributes: { Name: ["a", 1] } }, "Attributes.Name[1]"],
  [
    "one value where there may be several",
    "Locate",
    { Attributes: { Name: "a" } },
    "Attributes.Name",
  ],
  [
    "a date with no time zone",
    "Locate",
    { Attributes: { ActivationDate: "2026-12-29T10:00:00" } },
    "Attributes.ActivationDate",
  ],
  ["bytes that are not whole", "RNGSeed", { Data: "abc" }, "Data"],
])("an operation of KMIP says where it has %s", (_, operation, body, path) => {
  const target = `/api/v1/kmip/operations/${operation}`;
  expect(refuse({ ...change, target, text: JSON.stringify(body) })).toMatchObject({
    code: "bad_request",
    errors: [{ path }],
  });
});

test("an operation of KMIP is taken with every way of writing a value", () => {
  const taken = (operation: string, body: object) =>
    refuse({
      ...change,
      target: `/api/v1/kmip/operations/${operation}`,
      text: JSON.stringify(body),
    });
  const dates = ["2026-12-01T00:00:00Z", "2026-12-28T00:00:00+01:00"];
  const link = { type: "NameReference", value: "payroll" };
  const UsageLimits = { UsageLimitsTotal: "0x1000000000000000", UsageLimitsUnit: "Byte" };
  expect(taken("Locate", { Attributes: { ...attributes, InitialDate: dates } })).toBeUndefined();
  expect(taken("Locate", { Attributes: { GroupLink: [link], UsageLimits } })).toBeUndefined();
  expect(taken("Destroy", { UniqueIdentifier: link })).toBeUndefined();
  // A name that the standard does not give, as that of another maker, is its number.
  const Attributes = { CryptographicAlgorithm: "0x80000001", CryptographicUsageMask: [] };
  expect(taken("Create", { ObjectType: "SymmetricKey", Attributes })).toBeUndefined();
});

test("a `+` of a query is a plus and never a space", () => {
  const said = (result: string) => refuse({ ...look, target: `/api/v1/audit?result=${result}` });
  expect(said("fai%6Ced")).toBeUndefined();
  expect(said("fai+led")?.code).toBe("bad_request");
});
