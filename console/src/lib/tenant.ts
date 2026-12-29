import type { ConsolePath } from "./path";

/** The tenant of a server that was given no other, and that of who asks for KMIP from here (docs/tenants.md). */
export const defaultTenant = "default";

/** `tenant=acme`, or nothing for `default`: the addresses of a server with one tenant say nothing of it. */
const queryOf = (tenant: string) =>
  tenant === defaultTenant ? "" : `?tenant=${encodeURIComponent(tenant)}`;

/** The page of an object. Two tenants may have the same identifier, so its address has the tenant too. */
export const objectPath = (id: string, tenant: string = defaultTenant): ConsolePath =>
  `/objects/${encodeURIComponent(id)}${queryOf(tenant)}`;

/** What some answer of the server says of tenants, wherever it does: of an object, a client, a line, a difference. */
export function tenantsIn(answer: unknown): string[] {
  if (Array.isArray(answer)) return answer.flatMap(tenantsIn);
  if (typeof answer !== "object" || answer === null) return [];
  const { tenant, pages, items, differences, half_done } = answer as Readonly<
    Partial<Record<string, unknown>>
  >;
  return [
    ...(typeof tenant === "string" ? [tenant] : []),
    ...[pages, items, differences, half_done].flatMap((it) =>
      Array.isArray(it) ? tenantsIn(it) : [],
    ),
  ];
}
