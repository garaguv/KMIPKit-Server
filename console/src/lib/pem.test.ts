import { expect, test } from "vitest";

import { certificate } from "#test";

import { fromHex, toHex } from "./bytes";
import { keyOf, kmipObject, pemsOf, readPem, serialNumberOf } from "./pem";

test("what a PEM has, in its order, whatever is around it and in one line too", () => {
  const key = "-----BEGIN PUBLIC KEY-----\nAAEC\n-----END PUBLIC KEY-----";
  const blocks = readPem(`subject=app\n${certificate.pem.replaceAll("\n", "")}\n${key}\n`);
  expect(blocks.map(({ kind }) => kind)).toEqual(["CERTIFICATE", "PUBLIC KEY"]);
  expect(blocks[1]?.der).toEqual(Uint8Array.of(0, 1, 2));
});

test("what is not whole is not there", () => {
  expect(readPem(certificate.pem.slice(0, -5))).toEqual([]);
  expect(readPem("-----BEGIN A-----\n!!!\n-----END A-----")).toEqual([]);
  expect(readPem("a text")).toEqual([]);
});

test("the serial number is the one that openssl says, and only of a certificate", () => {
  const der = readPem(certificate.pem)[0]?.der ?? new Uint8Array();
  expect(toHex(serialNumberOf(der) ?? new Uint8Array())).toBe(certificate.serialNumber);
  for (const cut of [0, 1, 4, 20, der.length - 1]) {
    expect(serialNumberOf(der.subarray(0, cut)), `${cut} bytes`).toBeUndefined();
  }
  expect(serialNumberOf(new TextEncoder().encode("a text, and not a certificate"))).toBeUndefined();
});

/** A value of a DER, in hexadecimal: its tag, how long it is and what it has. */
function der(tag: string, ...inside: string[]): string {
  const content = inside.join("");
  const bytes = content.length / 2;
  const length = bytes.toString(16).padStart(bytes > 0xff ? 4 : 2, "0");
  return tag + (bytes < 0x80 ? "" : bytes > 0xff ? "82" : "81") + length + content;
}
const [sequence, integer, bits, octets, oid] = ["30", "02", "03", "04", "06"];
const facts = (kind: string, hex: string) => keyOf(kind, fromHex(hex) ?? new Uint8Array());

test("the algorithm and the length of a key of RSA are read in the four ways it comes", () => {
  // None is a key: they are numbers of that length, with the zero that says that they are not negative.
  for (const length of [2048, 3072, 2047]) {
    const modulus = der(
      integer,
      `${length % 8 === 0 ? "00c1" : "61"}${"5b".repeat(length / 8 - (length % 8 === 0 ? 1 : 0))}`,
    );
    const rsa = der(sequence, der(oid, "2a864886f70d010101"), "0500");
    const [open, whole] = [der(sequence, modulus, "0203010001"), der(sequence, "020100", modulus)];
    const expected = { algorithm: "RSA", length };
    expect(facts("RSA PUBLIC KEY", open)).toEqual(expected);
    expect(facts("RSA PRIVATE KEY", whole)).toEqual(expected);
    expect(facts("PUBLIC KEY", der(sequence, rsa, der(bits, "00", open)))).toEqual(expected);
    expect(facts("PRIVATE KEY", der(sequence, "020100", rsa, der(octets, whole)))).toEqual(
      expected,
    );
  }
});

test.each([
  ["P-256", "2a8648ce3d030107", 256],
  ["P-384", "2b81040022", 384],
  ["P-521", "2b81040023", 521],
  ["P-224", "2b81040021", 224],
  ["brainpoolP256r1", "2b2403030208010107", 256],
  ["brainpoolP384r1", "2b240303020801010b", 384],
  ["brainpoolP512r1", "2b240303020801010d", 512],
  ["secp256k1", "2b8104000a", 256],
])("a key of EC on %s has the length of its curve", (_, curve, length) => {
  const ec = der(sequence, der(oid, "2a8648ce3d0201"), der(oid, curve));
  const expected = { algorithm: "EC", length };
  expect(facts("PUBLIC KEY", der(sequence, ec, der(bits, "0004")))).toEqual(expected);
  expect(facts("PRIVATE KEY", der(sequence, "020100", ec, der(octets, "00")))).toEqual(expected);
  const alone = der(sequence, "020101", der(octets, "01"), der("a0", der(oid, curve)));
  expect(facts("EC PRIVATE KEY", alone)).toEqual(expected);
});

test("a key of ML-KEM says its name, and each half has its length", () => {
  const kem = der(sequence, der(oid, "608648016503040402"));
  expect(facts("PUBLIC KEY", der(sequence, kem, der(bits, "0001")))).toEqual({
    algorithm: "ML_KEM_768",
    length: 9472,
  });
  expect(facts("PRIVATE KEY", der(sequence, "020100", kem, der(octets, "01")))).toEqual({
    algorithm: "ML_KEM_768",
    length: 19_200,
  });
});

test("a key of Ed25519 says which it is", () => {
  const ed = der(sequence, der(oid, "2b6570"));
  const expected = { algorithm: "Ed25519", length: 256 };
  expect(facts("PUBLIC KEY", der(sequence, ed, der(bits, "0001")))).toEqual(expected);
  expect(facts("PRIVATE KEY", der(sequence, "020100", ed, der(octets, "01")))).toEqual(expected);
});

test("of a key that is not known nothing is said, nor of what is not a key", () => {
  // Ed448, EC on secp224k1, and EC with no curve.
  const ed = der(sequence, der(oid, "2b6571"));
  const other = der(sequence, der(oid, "2a8648ce3d0201"), der(oid, "2b81040020"));
  const none = der(sequence, der(oid, "2a8648ce3d0201"));
  for (const name of [ed, other, none])
    expect(facts("PUBLIC KEY", der(sequence, name, der(bits, "0001")))).toBeUndefined();
  const [, whole = ""] = /-----\n([\s\S]*?)\n-----/.exec(certificate.pem) ?? [];
  const text = toHex(Uint8Array.from(atob(whole), (it) => it.charCodeAt(0)));
  for (const kind of ["PUBLIC KEY", "PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY", "OTHER"]) {
    expect(facts(kind, text), kind).toBeUndefined();
    for (const wrong of ["", "30", "3000", "3003020100", "308002", "0a".repeat(40)])
      expect(facts(kind, wrong), `${kind} ${wrong}`).toBeUndefined();
  }
});

test("a PEM is an object of KMIP, with its format", () => {
  expect(kmipObject({ kind: "CERTIFICATE", bytes: "3000" })).toEqual({
    tag: "Certificate",
    object: { CertificateType: "X_509", CertificateValue: "3000" },
  });
  expect(kmipObject({ kind: "RSA PRIVATE KEY", bytes: "3000" })).toEqual({
    tag: "PrivateKey",
    object: { KeyBlock: { KeyFormatType: "PKCS_1", KeyValue: { KeyMaterial: "3000" } } },
  });
  const p256 = der(sequence, der(oid, "2a8648ce3d0201"), der(oid, "2a8648ce3d030107"));
  const bytes = der(sequence, p256, der(bits, "0004"));
  expect(kmipObject({ kind: "PUBLIC KEY", bytes })?.object.KeyBlock).toEqual({
    KeyFormatType: "X_509",
    KeyValue: { KeyMaterial: bytes },
    CryptographicAlgorithm: "EC",
    CryptographicLength: 256,
  });
  expect(kmipObject({ kind: "ENCRYPTED PRIVATE KEY", bytes: "3000" })).toBeUndefined();
  expect(pemsOf("PublicKey")).toEqual(["PUBLIC KEY", "RSA PUBLIC KEY"]);
  expect(pemsOf("SymmetricKey")).toEqual([]);
});
