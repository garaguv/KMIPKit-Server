import { ApiError, type Schemas } from "#api";
import { fromHex, toBase64 } from "#lib/bytes";
import { kmipChild, type KmipItem } from "#lib/kmip";
import { canBeTyped } from "#lib/visible";

import type { ObjectDetail } from "./operations";

/** What a PEM says that it has, by the *Key Format Type* in which a key came. */
const kinds: Readonly<Partial<Record<Schemas["ObjectType"], Readonly<Record<string, string>>>>> = {
  PublicKey: { X_509: "PUBLIC KEY", PKCS_1: "RSA PUBLIC KEY" },
  PrivateKey: { PKCS_8: "PRIVATE KEY" },
};

/** The format in which a key is asked for: the one that any other program reads. What is not here comes as it is kept. */
export const formatOf: Readonly<Partial<Record<Schemas["ObjectType"], string>>> = {
  PublicKey: "X_509",
  PrivateKey: "PKCS_8",
  SymmetricKey: "Raw",
};

/** Its name, unless a file cannot be known by it. The end: `.pem`, or `.bin` for bytes that say nothing of themselves. */
export const fileOf = ({ id, names, object_type }: ObjectDetail) =>
  `${canBeTyped(names[0] ?? "") ? names[0] : id}.${object_type === "Certificate" || object_type in kinds ? "pem" : "bin"}`;

const pem = (kind: string, bytes: Uint8Array) =>
  [
    `-----BEGIN ${kind}-----`,
    ...(toBase64(bytes).match(/.{1,64}/g) ?? []),
    `-----END ${kind}-----`,
    "",
  ].join("\n");

/** What goes in the file, of what a *Get* answered. */
export function contentOf(
  { object_type }: ObjectDetail,
  payload: KmipItem[],
): string | Uint8Array<ArrayBuffer> {
  const object = kmipChild({ tag: "ResponsePayload", value: payload }, object_type);
  const block = kmipChild(object, "KeyBlock");
  const { value } =
    kmipChild(object, "CertificateValue") ??
    kmipChild(object, "OpaqueDataValue") ??
    kmipChild(block, "KeyValue", "KeyMaterial") ??
    {};
  const bytes = typeof value === "string" ? fromHex(value) : undefined;
  if (bytes === undefined) throw new ApiError(200, "unexpected_answer");
  if (object_type === "Certificate") return pem("CERTIFICATE", bytes);
  const known = kinds[object_type];
  if (known === undefined) return bytes;
  // A PEM that says another thing than what it has is read as something else.
  const format = kmipChild(block, "KeyFormatType")?.value;
  const kind = typeof format === "string" ? known[format] : undefined;
  if (kind === undefined) throw new ApiError(200, "unexpected_answer");
  return pem(kind, bytes);
}
