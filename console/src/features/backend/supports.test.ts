import { expect, test } from "vitest";

import { example } from "#test";

import { byCall } from "./supports";

test("each call is there once, with its keys by their class", () => {
  const calls = byCall(example("getPlugin").capabilities.supports);
  expect(new Set(calls.map(({ call }) => call)).size).toBe(calls.length);
  expect(calls.find(({ call }) => call === "ImportKey")?.keys).toEqual([
    {
      class: "Symmetric",
      kinds: [
        "AES 128, 192, 256",
        "DES3 168",
        "ChaCha20 256",
        "ChaCha20Poly1305 256",
        "HMAC_SHA224",
        "HMAC_SHA256",
        "HMAC_SHA384",
        "HMAC_SHA512",
      ],
    },
    { class: "Private", kinds: ["RSA", "EC", "DSA"] },
    { class: "SecretData", kinds: [] },
    { class: "Opaque", kinds: [] },
  ]);
  expect(calls.at(-1)).toEqual({ call: "RefreshRef", keys: [{ class: null, kinds: [] }] });
});

test("sizes of any algorithm are said alone, and what comes twice is said once", () => {
  const sizes = { call: "Sign", class: "Private", algorithm: null, lengths: [2048, 3072] } as const;
  const twice = [sizes, sizes].map((it) => ({ ...it, lengths: [...it.lengths] }));
  expect(byCall(twice)).toEqual([
    { call: "Sign", keys: [{ class: "Private", kinds: ["2048, 3072"] }] },
  ]);
});
