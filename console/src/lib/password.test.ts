import { expect, test } from "vitest";

import { fromBase64 } from "./bytes";
import { passwordHash } from "./password";

test("the hash is the text that the server reads, with another salt each time", async () => {
  const [one, other] = await Promise.all([passwordHash("contraseña"), passwordHash("contraseña")]);
  expect(one).not.toBe(other);
  // Decision 0101: 16 bytes of salt and 32 of result, in Base64 with no padding.
  const [, salt = "", hash = ""] =
    /^\$pbkdf2-sha256\$i=600000\$([A-Za-z0-9+/]{22})\$([A-Za-z0-9+/]{43})$/.exec(one) ?? [];
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode("contraseña"),
    "PBKDF2",
    false,
    ["deriveBits"],
  );
  const again = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      hash: "SHA-256",
      salt: fromBase64(salt) ?? new Uint8Array(),
      iterations: 600_000,
    },
    key,
    256,
  );
  expect(new Uint8Array(again)).toEqual(fromBase64(hash));
});
