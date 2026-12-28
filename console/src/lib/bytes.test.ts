import { expect, test } from "vitest";

import { fromBase64, fromHex, sha256, toBase64, toHex, toText } from "./bytes";

const bytes = Uint8Array.of(0, 15, 16, 255);

test("bytes are written and read in hexadecimal and in Base64", () => {
  expect(toHex(bytes)).toBe("000f10ff");
  expect(fromHex("00:0F 10\nff")).toEqual(bytes);
  expect(fromHex("")).toEqual(new Uint8Array());
  expect(toBase64(bytes)).toBe("AA8Q/w==");
  expect(fromBase64("AA8Q\n/w==")).toEqual(bytes);
});

test("what is something else is not read", () => {
  expect(fromHex("0f1")).toBeUndefined();
  expect(fromHex("0x0f")).toBeUndefined();
  expect(fromBase64("a key!")).toBeUndefined();
  expect(toText(bytes)).toBeUndefined();
});

test("a text and its hash", async () => {
  expect(toText(new TextEncoder().encode("clave de Víctor"))).toBe("clave de Víctor");
  // That of FIPS 180-2, B.1.
  expect(await sha256(new TextEncoder().encode("abc"))).toBe(
    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
  );
});
