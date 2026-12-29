import { expect, test } from "vitest";

import { kmipText } from "#lib/kmip";
import { example } from "#test";

import {
  activationOf,
  algorithmsFor,
  bitsOf,
  lengthFor,
  parametersOf,
  purposes,
  purposesOf,
  usesFor,
} from "./newObject";
import { identifierOf } from "./uses";

const { supports } = example("getPlugin").capabilities;
const { structures, enumerations, masks } = example("describeKmip");
const names = enumerations.CryptographicAlgorithm ?? [];

test("the algorithms are those of the backend that KMIP has a name for, with their lengths", () => {
  const symmetric = algorithmsFor(supports, "CreateKey", "Symmetric", names, 4096);
  expect(symmetric).toContainEqual({ name: "AES", lengths: [128, 192, 256] });
  expect(symmetric).toContainEqual({ name: "HMAC_SHA256", lengths: [] });
  const pairs = algorithmsFor(supports, "CreateKeyPair", "Private", names, 3072);
  expect(pairs).toEqual([
    { name: "RSA", lengths: [2048, 3072] },
    { name: "EC", lengths: [256, 384, 521] },
  ]);
});

test("one that the server lets with none of its lengths is not there, and any is every one", () => {
  const pairs = algorithmsFor(supports, "CreateKeyPair", "Private", names, 1024);
  expect(pairs.map(({ name }) => name)).toEqual(["EC"]);
  const any = [{ call: "CreateKey", class: null, algorithm: null, lengths: [] }];
  expect(algorithmsFor(any, "CreateKey", "Symmetric", ["AES", "DES3"], 4096)).toHaveLength(2);
  expect(algorithmsFor(any, "CreateKeyPair", "Private", ["RSA"], 4096)).toEqual([]);
});

test("each algorithm begins with a length that it has", () => {
  expect(lengthFor({ name: "AES", lengths: [128, 256] })).toBe(256);
  expect(lengthFor({ name: "RSA", lengths: [2048, 3072, 4096] })).toBe(3072);
  expect(lengthFor({ name: "DES3", lengths: [168] })).toBe(168);
  expect(lengthFor({ name: "HMAC_SHA256", lengths: [] })).toBe(256);
});

test("what is written on a key has the names of the description", () => {
  const fields = structures.CryptographicParameters ?? [];
  for (const algorithm of ["RSA", "EC", "ML_KEM_768"])
    for (const purpose of purposesOf(algorithm))
      for (const [tag, value] of Object.entries(parametersOf(algorithm, 384, purpose) ?? {})) {
        const of = fields.find((field) => field.tag === tag)?.values[0]?.of;
        expect(of === null || enumerations[of ?? ""]?.includes(kmipText(value)), tag).toBe(true);
      }
  const uses = [...Object.values(purposes).flatMap((it) => [...it.private, ...it.public])];
  for (const use of [...uses, ...usesFor("AES"), ...usesFor("HMAC_SHA256")])
    expect(masks.CryptographicUsageMask).toContain(use);
  expect(parametersOf("EC", 521, "sign")).toEqual({ HashingAlgorithm: "SHA_512" });
  expect(parametersOf("EC", 256, "agree")).toBeUndefined();
});

test("the bits of a key are those of its bytes, but one of each byte in DES", () => {
  expect(bitsOf("AES", "00".repeat(32))).toBe(256);
  expect(bitsOf("DES3", "00".repeat(24))).toBe(168);
});

test("a key begins to be used now, on a date, or when somebody activates it", () => {
  expect(activationOf({ kind: "now" })).toBeInstanceOf(Date);
  expect(activationOf({ kind: "date", date: "2027-01-01T00:00:00Z" })).toBe("2027-01-01T00:00:00Z");
  expect(activationOf({ kind: "later" })).toBeUndefined();
});

test("an identifier is taken as it was pasted, with the spaces and the dashes that came with it or not", () => {
  const id = "6f0c3a52-9d1e-4c7b-8a25-0be3f1d4c960";
  expect(identifierOf(` ${id}\n`)).toBe(id);
  expect(identifierOf("6f0c3a52-9d1e-4c7b- 8a25-0be3f1d4c960")).toBe(id);
  expect(identifierOf("6F0C3A529D1E4C7B8A250BE3F1D4C960", [{ id }])).toBe(id);
  // Of one that is not known, nothing is guessed.
  expect(identifierOf("6f0c3a529d1e4c7b8a250be3f1d4c960")).toBe("6f0c3a529d1e4c7b8a250be3f1d4c960");
  expect(identifierOf("my key")).toBe("my key");
});
