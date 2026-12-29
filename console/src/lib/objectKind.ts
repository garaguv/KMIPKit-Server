/** What the server says of what an object is: an `ObjectSummary` of the contract. */
export interface KindOfObject {
  object_type: string;
  algorithm: string | null;
  length: number | null;
  curve: string | null;
  certificate_type: string | null;
  secret_data_type: string | null;
}

/** The names of KMIP as people write them: `X_509` is `X.509`, `P_256` is `P-256` and `HMAC_SHA256` is `HMAC-SHA256`. */
const written = (name: string) => (name === "X_509" ? "X.509" : name.replaceAll("_", "-"));

/** Exactly which one it is of its type, or `null` if nothing says it: "AES-256", "RSA-3072", "EC P-256", "X.509". */
export function exactKind(object: KindOfObject): string | null {
  const { algorithm, length, curve, certificate_type, secret_data_type } = object;
  if (certificate_type !== null) return written(certificate_type);
  if (secret_data_type !== null) return written(secret_data_type);
  if (curve !== null)
    return `${algorithm === null || algorithm.startsWith("EC") ? "EC" : written(algorithm)} ${written(curve)}`;
  if (algorithm === null) return length === null ? null : String(length);
  // One that has its length in its name says it once.
  return length === null || /\d$/.test(algorithm)
    ? written(algorithm)
    : `${written(algorithm)}-${length}`;
}
