import { expect, test } from "vitest";

import { certificate } from "#test";

import { toHex } from "./bytes";
import { readPem, serialNumberOf } from "./pem";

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
