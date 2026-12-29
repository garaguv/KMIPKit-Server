import { expect, test } from "vitest";

import { textOf, treeOf } from "./tree";

const none: ReadonlySet<string> = new Set();
const block = { KeyFormatType: "Raw", KeyValue: { KeyMaterial: "00ff" } };

test("a field is named, and a structure has its fields", () => {
  expect(treeOf(block, none, "KeyBlock")).toEqual({
    path: "",
    name: "KeyBlock",
    type: undefined,
    content: [
      { path: "/KeyFormatType", name: "KeyFormatType", type: undefined, content: "Raw" },
      {
        path: "/KeyValue",
        name: "KeyValue",
        type: undefined,
        content: [
          { path: "/KeyValue/KeyMaterial", name: "KeyMaterial", type: undefined, content: "00ff" },
        ],
      },
    ],
  });
});

test("a field that is there several times is so many, each in a place of its own", () => {
  const { content } = treeOf({ a: [1, null], b: true, c: [] }, none);
  expect(content).toEqual([
    { path: "/a/0", name: "a", type: undefined, content: "1" },
    { path: "/a/1", name: "a", type: undefined, content: "null" },
    { path: "/b", name: "b", type: undefined, content: "true" },
    { path: "/c", name: "c", type: undefined, content: [] },
  ]);
});

test("a value that says its type is that value, with it", () => {
  const link = { type: "NameReference", value: "payroll" };
  expect(treeOf({ GroupLink: [link] }, none).content).toEqual([
    { path: "/GroupLink/0", name: "GroupLink", type: "NameReference", content: "payroll" },
  ]);
  expect(JSON.stringify(treeOf({ Data: link }, new Set(["Data"])))).not.toContain("payroll");
});

test("a secret is neither in the tree nor in the text, with all that it has inside", () => {
  for (const secret of ["KeyMaterial", "KeyValue"]) {
    const secrets = new Set([secret]);
    expect(JSON.stringify(treeOf(block, secrets))).not.toContain("00ff");
    expect(textOf(block, secrets)).not.toContain("00ff");
    expect(textOf(block, secrets)).toContain("<secret>");
    const several = { KeyBlock: [block, block] };
    expect(JSON.stringify(treeOf(several, secrets))).not.toContain("00ff");
    expect(textOf(several, secrets)).not.toContain("00ff");
  }
  expect(textOf({ password: "x" }, new Set(["password"]))).toBe('{\n  "password": "<secret>"\n}');
  expect(JSON.parse(textOf(block, none))).toEqual(block);
});

test("a public key has no secret, though it is called as what is inside of one that has", () => {
  const secrets = new Set(["KeyValue"]);
  for (const tag of ["PublicKey", "Certificate", "CertificateRequest"]) {
    const object = { [tag]: { KeyBlock: block } };
    expect(JSON.stringify(treeOf(object, secrets))).toContain("00ff");
    expect(textOf(object, secrets)).toContain("00ff");
  }
  for (const tag of ["PrivateKey", "SymmetricKey", "SecretData"]) {
    const object = { [tag]: { KeyBlock: block } };
    expect(JSON.stringify(treeOf(object, secrets))).not.toContain("00ff");
    expect(textOf(object, secrets)).not.toContain("00ff");
  }
});
