import { expect, test } from "vitest";

import { act, drawHook, example, refusedKmip, serve, waitFor } from "#test";

import { useDescribeKmip, useObject } from "./hooks";
import { KmipError, useSendKmip } from "./kmip";

const material = "a5".repeat(16);
const describe = "GET /api/v1/kmip/description?version=3.0";
const id = "91b2e7d4-05fa-4f63-b1c8-7d2e9a604f13";

/** Registers a key, and gives what came of it and everything that TanStack Query keeps. */
async function register(answer: unknown) {
  const object = `GET /api/v1/objects/${id}`;
  const asked = serve({
    [describe]: { json: example("describeKmip") },
    [object]: { json: example("getObject") },
    "POST /api/v1/kmip": { json: answer },
  });
  const { now, client } = drawHook(() => ({
    send: useSendKmip(),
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
  const { said, kept, asked, sent } = await register(example("sendKmip"));
  expect(said).toEqual({
    values: {
      ObjectType: "SymmetricKey",
      UniqueIdentifier: "6f0c3a52-9d1e-4c7b-8a25-0be3f1d4c960",
    },
    payload: [
      { tag: "ObjectType", type: "Enumeration", value: "SymmetricKey" },
      {
        tag: "UniqueIdentifier",
        type: "Identifier",
        value: "6f0c3a52-9d1e-4c7b-8a25-0be3f1d4c960",
      },
    ],
  });
  expect(JSON.stringify(sent.find(({ method }) => method === "POST")?.body)).toContain(material);
  // The description is asked for once, by the screen and by what sends.
  expect(asked.filter((it) => it === describe)).toHaveLength(1);
  expect(asked.slice(-2)).toEqual(["POST /api/v1/kmip", `GET /api/v1/objects/${id}`]);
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
  expect(asked.at(-1)).toBe("POST /api/v1/kmip");
});

test("what is not an answer of KMIP says so", async () => {
  const { said } = await register({ tag: "ResponseMessage", value: [] });
  expect(said).toMatchObject({ name: "ApiError", code: "unexpected_answer" });
});
