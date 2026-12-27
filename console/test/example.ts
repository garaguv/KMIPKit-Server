import refused from "../api/examples/kmip/refused.json";
import type { Call, Result } from "../src/api/calls";
import { calls } from "../src/api/schema";

const files = import.meta.glob<unknown>("../api/examples/v1/**/*.json", {
  eager: true,
  import: "default",
});

/** What the contract gives as an example of the answer of a call, to change it as the test needs: `example("listNodes")`. */
export function example<Id extends Exclude<Call, "signOut">>(id: Id): Result<Id> {
  const [method, path] = calls[id];
  const file = files[`../api/examples/v1${path.replace(/\{(\w+)\}/g, "_$1")}.${method}.json`];
  return structuredClone(file) as Result<Id>;
}

/** What `sendKmip` answers when KMIP refuses it: a *Get* that would have carried a secret out. */
export const refusedKmip = (): Result<"sendKmip"> => structuredClone(refused);
