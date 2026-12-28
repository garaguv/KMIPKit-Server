import { expect, test } from "vitest";

import { fromBase64, toHex } from "#lib/bytes";
import { kmipChild, type KmipItem, kmipReply } from "#lib/kmip";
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
const key = (tag: Type, format: string | undefined, material: KmipItem["value"]): KmipItem[] => [
  {
    tag,
    value: [
      {
        tag: "KeyBlock",
        value: [
          { tag: "KeyFormatType", type: "Enumeration", value: format ?? "Raw" },
          { tag: "KeyValue", value: [{ tag: "KeyMaterial", type: "ByteString", value: material }] },
        ],
      },
    ],
  },
];

test("a public key is a PEM that says what it has, in lines of 64", () => {
  const payload = kmipReply(exampleKmip("Get"))?.payload ?? [];
  const pem = contentOf(object("PublicKey"), payload) as string;
  const [block, ...others] = readPem(pem);
  const material = kmipChild(
    { tag: "", value: payload },
    ...["PublicKey", "KeyBlock", "KeyValue", "KeyMaterial"],
  );
  expect(others).toEqual([]);
  expect(block?.kind).toBe("RSA PUBLIC KEY");
  expect(toHex(block?.der ?? new Uint8Array()).toUpperCase()).toBe(material?.value);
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
  const payload = [
    {
      tag: "Certificate",
      value: [
        { tag: "CertificateType", type: "Enumeration", value: "X_509" },
        { tag: "CertificateValue", type: "ByteString", value: toHex(der) },
      ],
    },
  ];
  expect(contentOf(object("Certificate"), payload)).toBe(`${certificate.pem}\n`);
});

test("any other is its bytes, with nothing around", () => {
  const bytes = Uint8Array.of(0, 255);
  expect(contentOf(object("SymmetricKey"), key("SymmetricKey", "Raw", "00FF"))).toEqual(bytes);
  expect(contentOf(object("SecretData"), key("SecretData", "Opaque", "00FF"))).toEqual(bytes);
  const opaque = [
    { tag: "OpaqueObject", value: [{ tag: "OpaqueDataValue", type: "ByteString", value: "00FF" }] },
  ];
  expect(contentOf(object("OpaqueObject"), opaque)).toEqual(bytes);
  expect(fileOf(object("SymmetricKey", { names: [] }))).toBe(`${object("SymmetricKey").id}.bin`);
});

test("what is not what was asked for is saved as nothing", () => {
  const wrong = [
    // Another object, one with no key, one that is not bytes, and one in a format that a PEM would lie about.
    key("SymmetricKey", "Raw", "00FF"),
    [{ tag: "PrivateKey", value: [] }],
    key("PrivateKey", "TransparentRSAPrivateKey", [{ tag: "Modulus", value: "0x01" }]),
    key("PrivateKey", "PKCS_1", "3003020101"),
  ];
  for (const payload of wrong)
    expect(() => contentOf(object("PrivateKey"), payload)).toThrow(
      expect.objectContaining({ code: "unexpected_answer" }),
    );
});
