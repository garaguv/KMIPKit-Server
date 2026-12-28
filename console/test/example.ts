import type { Call, Result } from "../src/api/calls";
import { calls } from "../src/api/schema";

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

const ofKmip = (name: string) =>
  structuredClone(files[`../api/examples/kmip/${name}.json`]) as Result<"sendKmip">;

/** What `sendKmip` answers to an operation: `exampleKmip("Encrypt")`. */
export const exampleKmip = (operation: string) =>
  operation === "Create" ? example("sendKmip") : ofKmip(operation);

/** What `sendKmip` answers when KMIP refuses it: a *Get* that would have carried a secret out, or another. */
export const refusedKmip = (
  why: "refused" | "refused_not_allowed" | "refused_not_found" = "refused",
) => ofKmip(why);
