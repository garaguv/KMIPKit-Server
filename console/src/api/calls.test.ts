import { expect, test } from "vitest";

import { example, serve } from "#test";

import { api } from "./calls";

const objects = { json: example("listObjects") };

test("a parameter of the path is one segment of it, and the rest are the query", async () => {
  const asked = serve({
    "GET /api/v1/clients/caf%C3%A9%2F..%2Fa%20b%3F/tickets?limit=10": {
      json: example("listTickets"),
    },
    "GET /api/v1/audit?operation=Get%20Attributes&user=a%2Bb%26c": {
      json: example("listAuditLines"),
    },
    "GET /api/v1/objects?key_gone=true&length=256": objects,
    "GET /api/v1/objects": objects,
  });
  await api.listTickets({ name: "café/../a b?", limit: 10 });
  await api.listAuditLines({ operation: "Get Attributes", user: "a+b&c" });
  await api.listObjects({ key_gone: true, length: 256 });
  // A filter that nobody chose, or that was written and taken out.
  await api.listObjects({ owner: undefined, name: "" });
  expect(asked).toHaveLength(4);
});

test("a name that the browser would take out of the address is not asked for", async () => {
  const asked = serve({});
  for (const id of [".", ".."])
    await expect(api.getObject({ id })).rejects.toMatchObject({ code: "not_found" });
  expect(asked).toEqual([]);
});

test("what is not a look has a body, though there is nothing to say; and a DELETE has none", async () => {
  const asked = serve({
    "POST /api/v1/comparison/run": { json: example("runComparison") },
    "DELETE /api/v1/comparison/run": { json: example("stopComparison") },
  });
  expect(await api.runComparison({})).toEqual(example("runComparison"));
  await api.stopComparison({});
  expect(asked.map(({ body }) => body)).toEqual([{}, undefined]);
});
