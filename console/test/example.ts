import type { Call, Result } from "../src/api/calls";
import { calls } from "../src/api/schema";
import { serve } from "./serve";

const files = import.meta.glob<unknown>("../api/examples/{v1,kmip}/**/*.json", {
  eager: true,
  import: "default",
});

/** What the contract gives as an example of the answer of a call, to change it as the test needs: `example("listNodes")`. */
export function example<Id extends Exclude<Call, "signOut">>(id: Id): Result<Id> {
  const [method, path] = calls[id];
  const file = files[`../api/examples/v1${path.replace(/\{(\w+)\}/g, "_$1")}.${method}.json`];
  return structuredClone(file) as Result<Id>;
}

const looks = Object.entries(calls).flatMap(([id, [method, path]]) =>
  method === "GET"
    ? {
        id: id as Parameters<typeof example>[0],
        asked: new RegExp(`^GET /api/v1${path.replace(/\{\w+\}/g, "[^/?]+")}(\\?|$)`),
      }
    : [],
);

/**
 * The example of a look by how it is asked, whatever the name in its path and its query:
 * `exampleOf("GET /api/v1/clients/x/tickets?limit=50")`. `undefined` if the contract has no such look.
 */
export function exampleOf(asked: string): unknown {
  const look = looks.find((it) => it.asked.test(asked));
  return look && example(look.id);
}

/** `serve`, with the example of the contract for each look that nobody says the answer of: for what draws whole screens. */
export const serveExamples: typeof serve = (answers) =>
  serve(
    new Proxy(answers, {
      get(said, asked: string) {
        const json = said[asked] === undefined ? exampleOf(asked) : undefined;
        return json === undefined ? said[asked] : { json };
      },
    }),
  );

const ofKmip = (name: string) =>
  structuredClone(files[`../api/examples/kmip/${name}.json`]) as Result<"sendKmip">;

/** What `sendKmip` answers to an operation: `exampleKmip("Encrypt")`. */
export const exampleKmip = (operation: string) =>
  operation === "Create" ? example("sendKmip") : ofKmip(operation);

/** What `sendKmip` answers when KMIP refuses it: a *Get* that would have carried a secret out, or another. */
export const refusedKmip = (
  why: "refused" | "refused_not_allowed" | "refused_not_found" = "refused",
) => ofKmip(why);
