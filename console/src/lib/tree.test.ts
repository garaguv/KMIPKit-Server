import { expect, test } from "vitest";

import { textOf, treeOf } from "./tree";

const none: ReadonlySet<string> = new Set();
const message = {
  tag: "KeyBlock",
  value: [
    { tag: "KeyFormatType", type: "Enumeration", value: "Raw" },
    { tag: "KeyValue", value: [{ tag: "KeyMaterial", type: "ByteString", value: "00ff" }] },
  ],
};

test("an item of KMIP is named by its tag, and a structure has its items", () => {
  expect(treeOf(message, none)).toEqual({
    path: "",
    name: "KeyBlock",
    type: undefined,
    content: [
      { path: "/0", name: "KeyFormatType", type: "Enumeration", content: "Raw" },
      {
        path: "/1",
        name: "KeyValue",
        type: undefined,
        content: [{ path: "/1/0", name: "KeyMaterial", type: "ByteString", content: "00ff" }],
      },
    ],
  });
});

test("any other JSON is named by its fields and its places", () => {
  const { content } = treeOf({ a: [1, null], b: true }, none);
  expect(content).toEqual([
    {
      path: "/a",
      name: "a",
      type: undefined,
      content: [
        { path: "/a/0", name: "0", type: undefined, content: "1" },
        { path: "/a/1", name: "1", type: undefined, content: "null" },
      ],
    },
    { path: "/b", name: "b", type: undefined, content: "true" },
  ]);
});

test("a secret is neither in the tree nor in the text, with all that it has inside", () => {
  for (const secret of ["KeyMaterial", "KeyValue"]) {
    const secrets = new Set([secret]);
    expect(JSON.stringify(treeOf(message, secrets))).not.toContain("00ff");
    expect(textOf(message, secrets)).not.toContain("00ff");
    expect(textOf(message, secrets)).toContain("<secret>");
  }
  expect(textOf({ password: "x" }, new Set(["password"]))).toBe('{\n  "password": "<secret>"\n}');
  expect(JSON.parse(textOf(message, none))).toEqual(message);
});

test("a public key has no secret, though it is called as what is inside of one that has", () => {
  const secrets = new Set(["KeyValue"]);
  for (const tag of ["PublicKey", "Certificate", "CertificateRequest"]) {
    const object = { tag, value: [message] };
    expect(JSON.stringify(treeOf(object, secrets))).toContain("00ff");
    expect(textOf(object, secrets)).toContain("00ff");
  }
  for (const tag of ["PrivateKey", "SymmetricKey", "SecretData"]) {
    const object = { tag, value: [message] };
    expect(JSON.stringify(treeOf(object, secrets))).not.toContain("00ff");
    expect(textOf(object, secrets)).not.toContain("00ff");
  }
});
