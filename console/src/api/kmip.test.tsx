import { expect, test } from "vitest";

import {
  act,
  drawHook,
  example,
  exampleKmip,
  misfitsOfKmip,
  refusedKmip,
  type Said,
  serve,
  waitFor,
} from "#test";

import { useDescribeKmip, useObject } from "./hooks";
import { KmipError, useAskKmip } from "./kmip";

const material = "a5".repeat(16);
const send = "POST /api/v1/kmip/operations/Register";
const describe = "GET /api/v1/kmip/description?version=3.0";
const id = "91b2e7d4-05fa-4f63-b1c8-7d2e9a604f13";

/** Registers a key, and gives what came of it and everything that TanStack Query keeps. */
async function register(answer: Said) {
  const object = `GET /api/v1/objects/${id}`;
  const asked = serve({
    [describe]: { json: example("describeKmip") },
    [object]: { json: example("getObject") },
    [send]: answer,
  });
  const { now, client } = drawHook(() => ({
    send: useAskKmip(),
    description: useDescribeKmip(),
    object: useObject(id),
  }));
  await waitFor(() => {
    expect(now().object.data).toBeDefined();
  });
  const said = await act(() =>
    now()
      .send("Register", {
        ObjectType: "SymmetricKey",
        Attributes: { CryptographicUsageMask: ["Encrypt"] },
        SymmetricKey: { KeyBlock: { KeyFormatType: "Raw", KeyValue: { KeyMaterial: material } } },
      })
      .catch((error: unknown) => error),
  );
  const kept = JSON.stringify(
    [client.getQueryCache().getAll(), client.getMutationCache().getAll()],
    (key, value: unknown) => (key === "client" ? undefined : value),
  );
  return { said, kept, asked: asked.map(({ method, path }) => `${method} ${path}`), sent: asked };
}

test("an operation is sent by its name and its values, and what is on the screen of an object is asked for again", async () => {
  const { said, kept, asked, sent } = await register({ json: example("askKmip") });
  expect(said).toEqual({
    ObjectType: "SymmetricKey",
    UniqueIdentifier: "6f0c3a52-9d1e-4c7b-8a25-0be3f1d4c960",
  });
  const { body } = sent.find(({ method }) => method === "POST") ?? {};
  expect(JSON.stringify(body)).toContain(material);
  expect(misfitsOfKmip("Register", body)).toEqual([]);
  expect(asked.slice(-2)).toEqual([send, `GET /api/v1/objects/${id}`]);
  expect(kept).toContain("describeKmip");
  expect(kept).not.toContain(material);
});

test("what KMIP refuses is a failure, with its reason as its code", async () => {
  const { said, asked } = await register(refusedKmip());
  expect(said).toBeInstanceOf(KmipError);
  expect(said).toMatchObject({
    status: "OperationFailed",
    code: "PermissionDenied",
    message: "the console gives no secret that is not wrapped: console.kmip_secret_material",
  });
  expect(asked.at(-1)).toBe(send);
});

test("what is refused before KMIP has it, or has no answer, is the failure of any call", async () => {
  const errors = [{ path: "Attributes.CryptographicLength", why: "it is not a number" }];
  const { said } = await register({ status: 400, code: "bad_request", errors });
  expect(said).toMatchObject({ name: "ApiError", code: "bad_request", problem: { errors } });
});

test("what is not an answer says so", async () => {
  for (const json of [[], null, "done"]) {
    const { said } = await register({ json });
    expect(said).toMatchObject({ name: "ApiError", code: "unexpected_answer" });
  }
});

test("the version is said only if it is not the one that the page speaks", async () => {
  const query = { json: exampleKmip("Query") };
  const asked = serve({
    "POST /api/v1/kmip/operations/Query": query,
    "POST /api/v1/kmip/operations/Query?version=2.1": query,
  });
  const { now } = drawHook(() => useAskKmip());
  await act(() => now()("Query", {}));
  await act(() => now()("Query", {}, "2.1"));
  expect(asked.map(({ path }) => path.split("?")[1])).toEqual([undefined, "version=2.1"]);
});
