import { expect, test } from "vitest";

import { example } from "#test";

import {
  addable,
  isChangeable,
  isDangerous,
  type ObjectDetail,
  offered,
  type Operation,
  refusalOf,
  usesNow,
} from "./operations";

const kmip = example("getKmip");
const description = example("describeKmip");
/** An object of the client who is here, that is as the example but for what is said: a private key, which is Sensitive. */
const object = (more: Partial<ObjectDetail> = {}): ObjectDetail => ({
  ...example("getObject"),
  owner: kmip.client,
  ...more,
});
const symmetric = { object_type: "SymmetricKey", links: [], attributes: [] } as const;
const link = (type: string) => ({ type, id: "1", exists: true });

test.each([
  ["PreActive", ["Activate", "ReKey", "Revoke", "Destroy"]],
  ["Active", ["ReKey", "Deactivate", "Revoke"]],
  ["Deactivated", ["ReKey", "Revoke", "Destroy"]],
  ["Compromised", ["ReKey", "Destroy"]],
  ["Destroyed", ["Revoke"]],
  ["DestroyedCompromised", []],
] as const)("what the table of states of KMIP allows of a key that is %s", (state, can) => {
  expect(offered(object({ ...symmetric, links: [], attributes: [], state }), kmip)).toEqual(can);
});

test("what the client may not ask for is not offered", () => {
  expect(offered(object(), { ...kmip, operations: ["Revoke", "Get"] })).toEqual(["Revoke"]);
  expect(offered(object(), { ...kmip, operations: [] })).toEqual([]);
});

test("a pair is replaced from its private key, once, and if its public key is known", () => {
  const pair = (...links: string[]) => offered(object({ links: links.map(link) }), kmip);
  expect(pair("PublicKeyLink")).toContain("ReKeyKeyPair");
  expect(pair("PublicKeyLink")).not.toContain("ReKey");
  expect(pair("PublicKeyLink", "ReplacementObjectLink")).not.toContain("ReKeyKeyPair");
  expect(pair()).not.toContain("ReKeyKeyPair");
});

test("why what is not offered is not, where who looks for it may wonder", () => {
  const why = (operation: Operation, more: Partial<ObjectDetail> = {}, secret_material = true) => {
    const it = object({ attributes: [], ...more });
    const answer = { ...kmip, secret_material };
    return offered(it, answer).includes(operation) ? "offered" : refusalOf(operation, it, answer);
  };
  const is = (tag: string, value: boolean) => ({
    attributes: [{ tag, type: "Boolean", value }],
  });
  expect(why("Destroy")).toBe("active");
  expect(why("Destroy", { state: "Destroyed" })).toBeUndefined();
  expect(why("Get")).toBe("offered");
  expect(why("Get", {}, false)).toBe("noSecrets");
  expect(why("Get", is("Sensitive", true))).toBe("sensitive");
  expect(why("Get", is("Extractable", false))).toBe("notExtractable");
  expect(why("Get", { key_gone: true })).toBe("keyGone");
  expect(why("Get", { state: "Destroyed" })).toBeUndefined();
  expect(why("ReKeyKeyPair", { links: [] })).toBe("noPublicKey");
  expect(why("ReKeyKeyPair", { links: [link("ReplacementObjectLink")] })).toBe("replaced");
  expect(why("ReKey")).toBeUndefined();
  expect(why("Activate")).toBeUndefined();
  // Of an object of another client nothing is offered, and that is why; but what could not be done in any case has its own.
  expect(why("Deactivate", { owner: "another" })).toBe("notTheirs");
  expect(why("Destroy", { owner: "another" })).toBe("active");
  expect(why("Activate", { owner: "another" })).toBeUndefined();
});

test("a secret leaves only if the server says it may, and never one that is Sensitive or not Extractable", () => {
  const leaves = (more: Partial<ObjectDetail>, secret_material: boolean) =>
    offered(object(more), { ...kmip, secret_material }).includes("Get");
  const has = (tag: string, value: boolean) => ({
    attributes: [{ tag, type: "Boolean", value }],
  });
  for (const object_type of ["Certificate", "PublicKey"] as const) {
    expect(leaves({ ...symmetric, links: [], attributes: [], object_type }, false)).toBe(true);
    expect(leaves({ object_type, ...has("Extractable", false) }, true)).toBe(false);
  }
  for (const object_type of ["SymmetricKey", "PrivateKey", "SecretData", "OpaqueObject"] as const) {
    expect(leaves({ object_type, attributes: [] }, false)).toBe(false);
    expect(leaves({ object_type, attributes: [] }, true)).toBe(true);
    expect(leaves({ object_type, ...has("Sensitive", true) }, true)).toBe(false);
    expect(leaves({ object_type, attributes: [], state: "Destroyed" }, true)).toBe(false);
    expect(leaves({ object_type, attributes: [], key_gone: true }, true)).toBe(false);
    expect(isDangerous("Get", object({ object_type }))).toBe(true);
  }
  expect(isDangerous("Get", object({ object_type: "PublicKey" }))).toBe(false);
});

test.each([
  ["PreActive", "notYet", "notYet"],
  ["Active", undefined, undefined],
  ["Deactivated", "noMore", "onlySome"],
  ["Compromised", "noMore", "onlySome"],
  ["Destroyed", "destroyed", "destroyed"],
] as const)(
  "a key that is %s is used as its mask says, protects only if it is active, and says why not",
  (state, encrypt, decrypt) => {
    const attributes = [
      { tag: "CryptographicUsageMask", type: "Integer", value: "Encrypt|Decrypt" },
    ];
    const why = (more: Partial<ObjectDetail> = {}, asked = kmip) =>
      usesNow(object({ state, attributes, ...more }), asked).map(({ why: it }) => it);
    expect(why()).toEqual([encrypt, decrypt]);
    expect(why({ attributes: [] })).toEqual([]);
    expect(why({}, { ...kmip, operations: [] })).toEqual(["notForClient", "notForClient"]);
    expect(why({ owner: "app" })).toEqual(["notTheirs", "notTheirs"]);
    expect(why({ tenant: "acme" })).toEqual(["otherTenant", "otherTenant"]);
    const gone = state === "Destroyed" ? "destroyed" : "keyGone";
    expect(why({ key_gone: true })).toEqual([gone, gone]);
  },
);

test("an attribute is added if the client gives it, the object lacks it or may have several, and it is in time", () => {
  const tags = (more: Partial<ObjectDetail>) =>
    addable(object(more), description).map(({ tag }) => tag);
  // The example has a Name, which may be several, and an Activation Date, which may not.
  expect(tags({})).toEqual(expect.arrayContaining(["Name", "Comment", "DeactivationDate"]));
  for (const not of ["ActivationDate", "State", "CryptographicAlgorithm", "Sensitive"])
    expect(tags({})).not.toContain(not);
  expect(tags({ attributes: [] })).not.toContain("ActivationDate");
  expect(tags({ attributes: [], state: "PreActive" })).toContain("ActivationDate");
  expect(tags({ state: "Destroyed" })).not.toContain("DeactivationDate");
});

test("an attribute is changed while its rules and its state let it", () => {
  const can = (tag: string, value: string | boolean, more: Partial<ObjectDetail> = {}) => {
    const described = description.attributes.find((it) => it.tag === tag);
    if (described === undefined) throw new Error(`The description has no ${tag}.`);
    return isChangeable(object(more), described, { tag, value });
  };
  expect(can("Name", "invoices")).toBe(true);
  expect(can("State", "Active")).toBe(false);
  expect(can("ActivationDate", "2099-01-01T00:00:00+00:00")).toBe(false);
  expect(can("ActivationDate", "2099-01-01T00:00:00+00:00", { state: "PreActive" })).toBe(true);
  expect(can("ProtectStopDate", "2099-01-01T00:00:00+00:00")).toBe(true);
  expect(can("ProtectStopDate", "2020-01-01T00:00:00+00:00")).toBe(false);
  expect(can("ProtectStopDate", "2099-01-01T00:00:00+00:00", { state: "Deactivated" })).toBe(false);
  // One way only.
  expect(can("Sensitive", true)).toBe(false);
  expect(can("Sensitive", false)).toBe(true);
  expect(can("Extractable", false)).toBe(false);
  expect(can("Extractable", true)).toBe(true);
});
