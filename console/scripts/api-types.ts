// Writes src/api/schema.ts, the types of the contract, from api/openapi.yaml. With --check it writes
// nothing and fails if the file is not the one the contract makes.
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

import openapi, { astToString } from "openapi-typescript";
import ts from "typescript";

const root = join(import.meta.dirname, "..");
const contract = join(root, "api", "openapi.yaml");
const schema = join(root, "src", "api", "schema.ts");

if (!existsSync(contract)) {
  console.log("api:types: there is no api/openapi.yaml yet, so there are no types to write");
} else {
  const types = `// Written by \`npm run api:types\` from api/openapi.yaml: do not edit it.\n${astToString(
    await openapi(pathToFileURL(contract), {
      alphabetize: true,
      inject: 'import type { Sentence } from "#lib/sentence";',
      // What the server says for a person is a type apart, so that nobody looks for a translation of it.
      transform: (_, { path }) =>
        path === "#/components/schemas/Sentence"
          ? ts.factory.createTypeReferenceNode("Sentence")
          : undefined,
    }),
  )}`;
  if (!process.argv.includes("--check")) {
    writeFileSync(schema, types);
    console.log("api:types: src/api/schema.ts is written");
  } else if (existsSync(schema) && readFileSync(schema, "utf8") === types) {
    console.log("check:api: src/api/schema.ts is that of the contract");
  } else {
    console.error("check:api: src/api/schema.ts is old: run `npm run api:types` and commit it");
    process.exitCode = 1;
  }
}
