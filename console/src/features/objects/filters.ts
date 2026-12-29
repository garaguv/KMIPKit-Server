import type { Filters, Schemas } from "#api";

/** What the list may be asked for, by the names of the contract, which are those of its address too. */
export type ObjectFilters = Filters<"listObjects">;

export const types = [
  "Certificate",
  "OpaqueObject",
  "PrivateKey",
  "PublicKey",
  "SecretData",
  "SymmetricKey",
] as const satisfies Schemas["ObjectType"][];

/** In the order in which an object goes through them. */
export const states = [
  "PreActive",
  "Active",
  "Deactivated",
  "Compromised",
  "Destroyed",
  "DestroyedCompromised",
] as const satisfies Schemas["State"][];

const names = [
  "name",
  "object_type",
  "state",
  "owner",
  "tenant",
  "algorithm",
  "length",
  "usage",
  "key_gone",
] as const satisfies (keyof ObjectFilters)[];

/** Those that are always seen. The others open apart. */
export const inSight: readonly (typeof names)[number][] = [
  "name",
  "object_type",
  "state",
  "owner",
  "tenant",
];

const isLength = (text: string) => /^\d+$/.test(text);

/** What the page itself refuses of an address. Of the rest the server says it. */
export const taken = { object_type: types, state: states, length: isLength, key_gone: ["true"] };

/** The filters that an address has. What cannot be one is as if it were not there, and `NotTaken` says it. */
export function filtersIn(address: URLSearchParams): ObjectFilters {
  const text = (name: string) => address.get(name) ?? undefined;
  const length = text("length") ?? "";
  return {
    name: text("name"),
    object_type: types.find((it) => it === text("object_type")),
    state: states.find((it) => it === text("state")),
    owner: text("owner"),
    tenant: text("tenant"),
    algorithm: text("algorithm"),
    length: isLength(length) ? Number(length) : undefined,
    usage: text("usage"),
    key_gone: text("key_gone") === "true" ? true : undefined,
  };
}

/** The address with these filters in the place of its own. */
export function withFilters(address: URLSearchParams, filters: ObjectFilters): URLSearchParams {
  const next = new URLSearchParams(address);
  for (const name of names) {
    const value = filters[name];
    if (value === undefined || value === "") next.delete(name);
    else next.set(name, String(value));
  }
  return next;
}

/** Those that are asked for, in their order. */
export const applied = (filters: ObjectFilters) =>
  names.flatMap((name) => {
    const value = filters[name];
    return value === undefined || value === "" ? [] : [{ name, value }];
  });
