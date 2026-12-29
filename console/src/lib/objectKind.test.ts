import { expect, test } from "vitest";

import { exactKind } from "./objectKind";

const nothing = {
  object_type: "SymmetricKey",
  algorithm: null,
  length: null,
  curve: null,
  certificate_type: null,
  secret_data_type: null,
};

test.each([
  [{ algorithm: "AES", length: 256 }, "AES-256"],
  [{ algorithm: "RSA", length: 3072 }, "RSA-3072"],
  [{ algorithm: "HMAC_SHA256", length: 256 }, "HMAC-SHA256"],
  [{ algorithm: "ML_KEM_768", length: null }, "ML-KEM-768"],
  [{ algorithm: "ECDSA", length: 256, curve: "P_256" }, "EC P-256"],
  [{ algorithm: "EC", length: 256 }, "EC-256"],
  [{ algorithm: "RSA", length: 2048, certificate_type: "X_509" }, "X.509"],
  [{ secret_data_type: "Password" }, "Password"],
  [{}, null],
])("%o is %s", (said, exact) => {
  expect(exactKind({ ...nothing, ...said })).toBe(exact);
});
