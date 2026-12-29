import { expect, test } from "vitest";

import { fromBase64, toHex } from "#lib/bytes";
import { kmipAt, type KmipValue, type KmipValues } from "#lib/kmip";
import { readPem } from "#lib/pem";
import { certificate, example, exampleKmip } from "#test";

import { contentOf, fileOf, formatOf } from "./file";
import type { ObjectDetail } from "./operations";

type Type = ObjectDetail["object_type"];

const object = (object_type: Type, more: Partial<ObjectDetail> = {}): ObjectDetail => ({
  ...example("getObject"),
  object_type,
  ...more,
});
/** What a Get answers of a key in a format. */
const key = (tag: Type, format: string | undefined, material: KmipValue): KmipValues => ({
  [tag]: {
    KeyBlock: { KeyFormatType: format ?? "Raw", KeyValue: { KeyMaterial: material } },
  },
});

test("a public key is a PEM that says what it has, in lines of 64", () => {
  const answer = exampleKmip("Get") as KmipValues;
  const pem = contentOf(object("PublicKey"), answer) as string;
  const [block, ...others] = readPem(pem);
  const material = kmipAt(answer, "PublicKey", "KeyBlock", "KeyValue", "KeyMaterial");
  expect(others).toEqual([]);
  expect(block?.kind).toBe("RSA PUBLIC KEY");
  expect(toHex(block?.der ?? new Uint8Array()).toUpperCase()).toBe(material);
  expect(pem.split("\n").every((line) => line.length <= 64)).toBe(true);
});

test.each([
  ["PublicKey", "PUBLIC KEY"],
  ["PrivateKey", "PRIVATE KEY"],
] as const)("a %s is asked for in the format that any program reads", (type, kind) => {
  const pem = contentOf(object(type), key(type, formatOf[type], "3003020101"));
  expect(pem).toBe(`-----BEGIN ${kind}-----\nMAMCAQE=\n-----END ${kind}-----\n`);
  expect(fileOf(object(type))).toBe("invoices 2026.pem");
});

test("a certificate is its PEM", () => {
  const der = fromBase64(certificate.pem.replaceAll(/-----[A-Z ]+-----/g, "")) ?? new Uint8Array();
  const answer = { Certificate: { CertificateType: "X_509", CertificateValue: toHex(der) } };
  expect(contentOf(object("Certificate"), answer)).toBe(`${certificate.pem}\n`);
});

test("any other is its bytes, with nothing around", () => {
  const bytes = Uint8Array.of(0, 255);
  expect(contentOf(object("SymmetricKey"), key("SymmetricKey", "Raw", "00FF"))).toEqual(bytes);
  expect(contentOf(object("SecretData"), key("SecretData", "Opaque", "00FF"))).toEqual(bytes);
  const opaque = { OpaqueObject: { OpaqueDataValue: "00FF" } };
  expect(contentOf(object("OpaqueObject"), opaque)).toEqual(bytes);
  expect(fileOf(object("SymmetricKey", { names: [] }))).toBe(`${object("SymmetricKey").id}.bin`);
});

test("what is not what was asked for is saved as nothing", () => {
  const wrong = [
    // Another object, one with no key, one that is not bytes, and one in a format that a PEM would lie about.
    key("SymmetricKey", "Raw", "00FF"),
    { PrivateKey: {} },
    key("PrivateKey", "TransparentRSAPrivateKey", { Modulus: "0x01" }),
    key("PrivateKey", "PKCS_1", "3003020101"),
  ];
  for (const answer of wrong)
    expect(() => contentOf(object("PrivateKey"), answer)).toThrow(
      expect.objectContaining({ code: "unexpected_answer" }),
    );
});
