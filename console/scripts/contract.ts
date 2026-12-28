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

export interface Call {
  operationId: string;
  responses: Record<string, { content?: Record<string, { schema: Schema }> }>;
  [other: string]: unknown;
}

const methods = ["get", "post", "put", "patch", "delete"] as const;

export interface Contract {
  info: { description: string };
  paths: Record<string, Partial<Record<(typeof methods)[number], Call>>>;
  components: { schemas: Record<string, Schema> };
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

/** The codes of the errors with the status of each, from the table at the top. */
export const codesOf = ({ info }: Contract) =>
  new Map(
    Array.from(info.description.matchAll(/^\| (\d{3}) \| `(\w+)` \|/gm), ([, status, code]) => [
      code ?? "",
      Number(status),
    ]),
  );

const prefix = "#/components/schemas/";

/** The name of the schema that a reference says. */
export const nameOf = (reference: string) => reference.slice(prefix.length);
