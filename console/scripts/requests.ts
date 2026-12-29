// What the contract asks of a request (api/openapi.yaml, "Who asks"), for the server of the examples to refuse what
// the real one refuses: what the page does wrong is seen while it is written.
import { readFileSync } from "node:fs";
import { join } from "node:path";

import { fitter, validatorOf } from "./check-contract.ts";
import {
  api,
  bodyOf,
  callsOf,
  type Contract,
  nameOf,
  queryOf,
  readContract,
  type Schema,
} from "./contract.ts";
import { kmipDocument, objectOf, readKmip } from "./kmip-openapi.ts";

/** A request as it came. The names of its headers are in small letters. */
export interface Sent {
  method: string;
  /** The path and the query, as they came. */
  target: string;
  headers: Readonly<Record<string, string | string[] | undefined>>;
  /** Its body. */
  text: string;
}

/** Why it is refused: a code of the contract, and what is wrong. */
export interface Refusal {
  code: string;
  detail: string;
  /** What is wrong, and where. */
  errors?: { path: string | null; why: string }[];
}

/** The operation of KMIP that an address names. */
export const operationIn = (path: string) => decodeURIComponent(path.split("/").at(-1) ?? "");

/** The name and the value of each parameter, each decoded once. A `+` is a plus. */
const pairsOf = (query: string) =>
  query === ""
    ? []
    : query.split("&").map((pair) => {
        const [name = "", ...value] = pair.split("=");
        return [decodeURIComponent(name), decodeURIComponent(value.join("="))] as const;
      });

/** The place of an error of Ajv as the server writes it: `Attributes.Name[1]`. `null` if it is of the whole. */
function placeOf({ instancePath, params }: ReturnType<ReturnType<typeof validatorOf>>[number]) {
  const { missingProperty, additionalProperty } = params as Record<string, string | undefined>;
  const names = [...instancePath.split("/").slice(1), missingProperty ?? additionalProperty];
  return (
    names
      .filter((name) => name !== undefined)
      .map((name, at) => (/^\d+$/.test(name) ? `[${name}]` : `${at === 0 ? "" : "."}${name}`))
      .join("") || null
  );
}

/** Gives the function that says why an operation of KMIP is refused before KMIP has it, whatever its version is. */
function kmipRefuserOf(contract: Contract) {
  const kmip = readKmip();
  const errorsOf = validatorOf(kmipDocument(kmip, contract));
  return (name: string, body: unknown): Refusal | undefined => {
    const operation = kmip.operations.find((it) => it.name === name);
    if (operation === undefined)
      return { code: "no_such_operation", detail: `The examples describe no ${name}.` };
    const found = errorsOf(objectOf(kmip, operation.request), body);
    // Of what fits none of several, that it does not: why each does not is no answer.
    const error = found.find(({ schemaPath }) => !schemaPath.includes("/oneOf/"));
    if (error === undefined) return undefined;
    const path = placeOf(error);
    const why = error.message ?? "is wrong";
    return {
      code: "bad_request",
      detail: `The request of ${name} is not one`,
      errors: [{ path, why }],
    };
  };
}

/**
 * Gives the function that says why the server would refuse a request, if it would for how it is written: in the order in
 * which the real one looks at it. `isSignedIn`: which calls there are is told to nobody else.
 */
export function refuserOf(contract: Contract = readContract()) {
  const calls = callsOf(contract).map((it) => ({
    ...it,
    fits: new RegExp(`^/api/v1${it.path.replaceAll(/\{\w+\}/g, "[^/]+")}$`),
  }));
  const misfits = fitter(contract);
  const refuseKmip = kmipRefuserOf(contract);
  const kmip = JSON.parse(readFileSync(join(api, "examples/v1/kmip.GET.json"), "utf8")) as {
    limits: { request_bytes: number };
  };

  /** A text of a query as the value that its schema has. */
  function valueOf(schema: Schema, text: string): unknown {
    const { type } = schema.$ref
      ? (contract.components.schemas[nameOf(schema.$ref)] ?? {})
      : schema;
    if (type === "integer" && /^-?\d+$/.test(text)) return Number(text);
    return type === "boolean" ? text === "true" : text;
  }

  return ({ method, target, headers, text }: Sent, isSignedIn = true): Refusal | undefined => {
    const isLook = method === "GET" || method === "HEAD";
    const elsewhere = (detail: string) => ({ code: "not_from_the_console", detail });
    const bad = (detail: string) => ({ code: "bad_request", detail });
    const [path = "", query = ""] = target.split("?");
    const isOfTheSession = path === "/api/v1/session";
    const another = { code: "method_not_allowed", detail: `${path} has no ${method}.` };

    if (Buffer.byteLength(text) > kmip.limits.request_bytes)
      return { code: "too_large", detail: "The request is too large." };
    // No call has PUT: the page asks with it whether there is a call at a path.
    const asksWhatThereIs = method === "PUT" && !isOfTheSession;
    if (!["GET", "HEAD", "POST", "DELETE"].includes(method) && !asksWhatThereIs) return another;
    if (!["same-origin", undefined].includes(headers["sec-fetch-site"] as string | undefined))
      return elsewhere("Another site asked for this.");
    if (headers["x-kmipkit-console"] !== "1")
      return elsewhere("The header X-KMIPKit-Console is missing.");
    if (!isLook) {
      if (headers.origin !== `http://${String(headers.host)}`)
        return elsewhere("The header Origin is not that of the console.");
      const [kind = ""] = String(headers["content-type"]).split(";");
      if (kind.trim().toLowerCase() !== "application/json")
        return { code: "not_json", detail: "The Content-Type has to be application/json." };
    }
    // The server says it.
    if (!isSignedIn && !isOfTheSession) return undefined;
    const there = calls.filter((it) => it.fits.test(path));
    // Whether the server has it, the server says.
    if (asksWhatThereIs && there.length > 0) return undefined;
    const found = there.find((it) => it.method === method);
    if (found === undefined)
      return there.length === 0
        ? { code: "no_such_call", detail: `The contract has no call ${method} ${path}.` }
        : another;

    const parameters = queryOf(contract, found);
    try {
      const seen = new Set<string>();
      for (const [name, value] of pairsOf(query)) {
        const parameter = parameters.find((it) => it?.name === name);
        if (parameter === undefined) return bad(`${name} is not a parameter of ${found.id}.`);
        if (seen.has(name)) return bad(`${name} is there twice.`);
        seen.add(name);
        const [wrong] = misfits(parameter.schema, valueOf(parameter.schema, value));
        if (wrong !== undefined) return bad(`${name}: ${wrong}`);
      }
      const missing = parameters.find((it) => it?.required === true && !seen.has(it.name));
      if (missing !== undefined) return bad(`${missing.name} is missing.`);
    } catch {
      return bad("The query cannot be decoded.");
    }

    const schema = bodyOf(contract, found.call);
    if (schema === undefined) return text === "" ? undefined : bad(`${found.id} takes no body.`);
    let body: unknown;
    try {
      body = JSON.parse(text);
    } catch {
      return bad("The body is not JSON.");
    }
    const [wrong] = misfits(schema, body);
    if (wrong !== undefined) return bad(`The body of ${found.id}: ${wrong}`);
    return found.id === "askKmip" ? refuseKmip(operationIn(path), body) : undefined;
  };
}
