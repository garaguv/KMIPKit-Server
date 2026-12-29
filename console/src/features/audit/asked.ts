import type { Filters } from "#api";
import { isInstant } from "#lib/dates";

/** The filters of the trail, by the names of the contract, in the order in which they are drawn. */
export const filterNames = [
  "object",
  "client",
  "tenant",
  "user",
  "operation",
  "result",
  "request",
  "from",
  "to",
] as const satisfies (keyof Filters<"listAuditLines">)[];

export type FilterName = (typeof filterNames)[number];

/** Those that are always seen. The others open apart. */
export const inSight: readonly FilterName[] = [
  "object",
  "client",
  "tenant",
  "operation",
  "result",
  "from",
];

/** How a line may have ended, as the contract names it. */
export const results = ["success", "failed", "unknown", "intention"] as const;

/** What an address asks for: `/audit?object=…`. Another screen comes here with it. */
export function askedIn(address: URLSearchParams) {
  const of = (name: FilterName) => address.get(name) ?? undefined;
  const instant = (name: "from" | "to") => {
    const text = of(name);
    return text !== undefined && isInstant(text) ? text : undefined;
  };
  return {
    object: of("object"),
    client: of("client"),
    tenant: of("tenant"),
    user: of("user"),
    operation: of("operation"),
    result: results.find((it) => it === of("result")),
    request: of("request"),
    from: instant("from"),
    to: instant("to"),
  } satisfies Filters<"listAuditLines">;
}

export type Asked = ReturnType<typeof askedIn>;

/** The same address with other filters. What it says besides stays. */
export function addressWith(address: URLSearchParams, asked: Partial<Asked>): URLSearchParams {
  const next = new URLSearchParams(address);
  for (const name of filterNames) {
    const value = asked[name] ?? "";
    if (value === "") next.delete(name);
    else next.set(name, value);
  }
  return next;
}
