// Writes src/api/schema.ts, the types of the contract and where each of its calls is, from api/openapi.yaml.
// With --check it writes nothing and fails if the file is not the one the contract makes.
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

import openapi, { astToString } from "openapi-typescript";
import ts from "typescript";

import { api, callsOf, readContract } from "./contract.ts";

const schema = join(api, "..", "src", "api", "schema.ts");

const calls = callsOf(readContract())
  .toSorted((one, other) => (one.id < other.id ? -1 : 1))
  .map(({ id, method, path }) => `    ${id}: ["${method}", "${path}"],\n`);

const types = `// Written by \`npm run api:types\` from api/openapi.yaml: do not edit it.\n${astToString(
  await openapi(pathToFileURL(join(api, "openapi.yaml")), {
    alphabetize: true,
    inject: 'import type { Sentence } from "#lib/sentence";',
    // What the server says for a person is a type apart, so that nobody looks for a translation of it.
    transform: (_, { path }) =>
      path === "#/components/schemas/Sentence"
        ? ts.factory.createTypeReferenceNode("Sentence")
        : undefined,
  }),
)}/** The method and the path of each call, by its operationId. */
export const calls = {
${calls.join("")}} as const satisfies Record<keyof operations, readonly [string, string]>;
`;
if (!process.argv.includes("--check")) {
  writeFileSync(schema, types);
  console.log("api:types: src/api/schema.ts is written");
} else if (existsSync(schema) && readFileSync(schema, "utf8") === types) {
  console.log("check:api: src/api/schema.ts is that of the contract");
} else {
  console.error("check:api: src/api/schema.ts is old: run `npm run api:types` and commit it");
  process.exitCode = 1;
}
