import { expect, test } from "vitest";

import { objectPath, tenantsIn } from "./tenant";

test("the address of an object has its tenant, and says nothing of the one that every server has", () => {
  expect(objectPath("a/7")).toBe("/objects/a%2F7");
  expect(objectPath("7", "default")).toBe("/objects/7");
  expect(objectPath("7", "acme.eu")).toBe("/objects/7?tenant=acme.eu");
});

test("the tenants of an answer are found in each thing of it, and in its pages", () => {
  const line = (tenant: string) => ({ tenant, object: "7" });
  expect(tenantsIn({ pages: [{ items: [line("default")] }, { items: [line("acme")] }] })).toEqual([
    "default",
    "acme",
  ]);
  expect(tenantsIn({ differences: [line("acme"), { kind: "unknown" }] })).toEqual(["acme"]);
  expect(tenantsIn({ half_done: null, tenant: "acme" })).toEqual(["acme"]);
  expect(tenantsIn({ values: { tenant: "acme" } })).toEqual([]);
  expect(tenantsIn(undefined)).toEqual([]);
});
