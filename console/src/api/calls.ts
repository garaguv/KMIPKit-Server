import { ApiError, type ApiPath, request } from "./request";
import { calls, type components, type operations } from "./schema";

export type { ApiPath };

/** What the contract calls each thing that it gives or takes: `Schemas["Client"]`. */
export type Schemas = components["schemas"];

/** A call of the contract, by its operationId. */
export type Call = keyof typeof calls;

type Parameters<Id extends Call> = operations[Id]["parameters"];
type Given<Some> = [NonNullable<Some>] extends [never] ? unknown : NonNullable<Some>;
/** What may be left out may be `undefined` too: a filter that nobody chose. */
type Loose<Some> = {
  [Name in keyof Some]: undefined extends Some[Name] ? Some[Name] | undefined : Some[Name];
};

type Named<Id extends Call> = Loose<Given<Parameters<Id>["path"]> & Given<Parameters<Id>["query"]>>;

/**
 * What a call is given: its body, if it has one, and if not the parameters of its path and of its query. One that has a body
 * and a name in its path is given them all: `{ operation, body }`.
 */
export type Input<Id extends Call> = operations[Id] extends {
  requestBody: { content: { "application/json": infer Body } };
}
  ? [NonNullable<Parameters<Id>["path"]>] extends [never]
    ? Body
    : Named<Id> & { body: Body }
  : Named<Id>;

type Answers<Id extends Call> = operations[Id]["responses"];
type Json<Answer> = Answer extends { content: { "application/json": infer Body } }
  ? Body
  : undefined;

/** What a call answers when it goes well. */
export type Result<Id extends Call> = Json<Answers<Id>[keyof Answers<Id> & (200 | 202 | 204)]>;

/** Each parameter that the path names is a segment of it, and the rest are the query. */
function addressOf(path: string, input: Readonly<Record<string, unknown>>): ApiPath {
  const query = new Map(Object.entries(input));
  const segments = path.replaceAll(/\{(\w+)\}/g, (_, name: string) => {
    const value = String(query.get(name));
    query.delete(name);
    // The browser takes these out of an address, and would ask for something else (decision 0101).
    if (value === "." || value === "..") throw new ApiError(404, "not_found");
    return encodeURIComponent(value);
  });
  const asked = Array.from(query)
    .filter(([, value]) => value !== undefined && value !== "")
    .map(([name, value]) => `${name}=${encodeURIComponent(String(value))}`);
  return `/api/v1${segments}${asked.length === 0 ? "" : `?${asked.join("&")}`}` as ApiPath;
}

/**
 * The function of each call of the contract, by its operationId: `api.getClient({ name })`. Those of the
 * screens are the hooks, which use these.
 */
export const api = Object.fromEntries(
  Object.entries(calls).map(([id, [method, path]]) => [
    id,
    async (input: Readonly<Record<string, unknown>>, signal?: AbortSignal) => {
      if (method !== "POST") return request(method, addressOf(path, input), { signal });
      const { body, ...names } = path.includes("{") ? input : { body: input };
      return request(method, addressOf(path, names), { body, signal });
    },
  ]),
) as unknown as { [Id in Call]: (input: Input<Id>, signal?: AbortSignal) => Promise<Result<Id>> };
