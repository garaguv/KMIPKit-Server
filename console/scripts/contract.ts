// The contract of the API (api/openapi.yaml) as data, for the scripts that read it.
import { readFileSync } from "node:fs";
import { join } from "node:path";

import { parse } from "yaml";

export const api = join(import.meta.dirname, "..", "api");

/** Of a schema, what the scripts look at. */
export interface Schema {
  $ref?: string;
  type?: string | string[];
  enum?: unknown[];
  properties?: Record<string, Schema>;
  items?: Schema;
  allOf?: Schema[];
  oneOf?: Schema[];
  [other: string]: unknown;
}

/** A parameter of a call: what is in its path, or in its query. */
export interface Parameter {
  name: string;
  in: string;
  schema: Schema;
  [other: string]: unknown;
}

interface Reference {
  $ref: string;
}
interface Body {
  content: Record<string, { schema: Schema }>;
}

export interface Call {
  operationId: string;
  parameters?: (Parameter | Reference)[];
  requestBody?: Body | Reference;
  responses: Record<string, { content?: Record<string, { schema: Schema }> }>;
  [other: string]: unknown;
}

const methods = ["get", "post", "put", "patch", "delete"] as const;

export interface Contract {
  info: { description: string; [other: string]: unknown };
  paths: Record<string, Partial<Record<(typeof methods)[number], Call>> & Pick<Call, "parameters">>;
  components: {
    schemas: Record<string, Schema>;
    parameters: Record<string, Parameter>;
    requestBodies: Record<string, Body>;
    [other: string]: unknown;
  };
  [other: string]: unknown;
}

export const readContract = (text = readFileSync(join(api, "openapi.yaml"), "utf8")): Contract =>
  parse(text, { strict: true }) as Contract;

/** Each call, with its method, its path and what it answers when it goes well: a status and, if it has a body, its schema. */
export const callsOf = ({ paths }: Contract) =>
  Object.entries(paths).flatMap(([path, item]) =>
    methods.flatMap((name) => {
      const call = item[name];
      if (call === undefined) return [];
      const [status, answer] =
        Object.entries(call.responses).find(([it]) => it.startsWith("2")) ?? [];
      return [
        {
          call,
          id: call.operationId,
          method: name.toUpperCase(),
          path,
          status: Number(status),
          schema: answer?.content?.["application/json"]?.schema,
        },
      ];
    }),
  );

/** The codes of the errors with the status that each may have, from the table at the top. */
export const codesOf = ({ info }: Contract) =>
  new Map(
    Array.from(
      info.description.matchAll(/^\| (\d{3}(?:, \d{3})*) \| `(\w+)` \|/gm),
      ([, statuses = "", code = ""]) => [code, statuses.split(", ").map(Number)],
    ),
  );

/** The parameters that the query of a call may have. The page does not count on what is built after (`x-stage: 4`). */
export const queryOf = (
  { paths, components }: Contract,
  { path, call }: { path: string; call: Call },
) =>
  [...(paths[path]?.parameters ?? []), ...(call.parameters ?? [])]
    .map((it) =>
      "$ref" in it ? components.parameters[(it.$ref as string).split("/").at(-1) ?? ""] : it,
    )
    .filter((it) => it?.in === "query" && it["x-stage"] === undefined);

/** What the body of a call has to be, if it has one. */
export function bodyOf({ components }: Contract, { requestBody: body }: Call): Schema | undefined {
  const whole =
    body && "$ref" in body ? components.requestBodies[body.$ref.split("/").at(-1) ?? ""] : body;
  return whole?.content["application/json"]?.schema;
}

const prefix = "#/components/schemas/";

/** The name of the schema that a reference says. */
export const nameOf = (reference: string) => reference.slice(prefix.length);
