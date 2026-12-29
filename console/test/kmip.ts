import { Ajv2020 } from "ajv/dist/2020.js";
import addFormats from "ajv-formats";

import type { KmipValues } from "#lib/kmip";

import type { Asked } from "./serve";

const files = import.meta.glob<object>("../api/kmip.openapi.json", {
  eager: true,
  import: "default",
});

const ajv = new Ajv2020({ strict: false });
addFormats(ajv);
ajv.addSchema({ $id: "kmip", ...files["../api/kmip.openapi.json"] });

const placeOf = {
  request: "requestBody",
  answer: "responses/200",
} as const;

/** What of some values the server would not take for an operation, or would not answer: nothing, if they are right. */
export function misfitsOfKmip(
  operation: string,
  values: unknown,
  of: keyof typeof placeOf = "request",
): string[] {
  const post = `kmip#/paths/~1kmip~1operations~1${operation}/post`;
  const fits = ajv.getSchema(`${post}/${placeOf[of]}/content/application~1json/schema`);
  if (fits === undefined) return [`there is no ${operation}`];
  return fits(values) === true
    ? []
    : (fits.errors ?? []).map(({ instancePath, message }) => `${instancePath} ${message}`);
}

/** The last operation of KMIP that was asked for: its name, its version, if it was said, and its values. */
export function lastKmip(asked: readonly Asked[]) {
  const { path = "", body } = asked.findLast(({ method }) => method === "POST") ?? {};
  const [, operation = "", version] =
    /^\/api\/v1\/kmip\/operations\/(\w+)(?:\?version=(.*))?$/.exec(path) ?? [];
  // Whatever a test is about, what the page sends is what the contract takes.
  const misfits = misfitsOfKmip(operation, body);
  if (misfits.length > 0) throw new Error(`${operation}: ${misfits.join("; ")}`);
  return { operation, version, payload: body as KmipValues };
}
