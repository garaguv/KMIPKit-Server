import { fromBase64 } from "./bytes";
import type { KmipValues } from "./kmip";

/** One of the things that a PEM has. */
export interface PemBlock {
  /** What it says it is: `CERTIFICATE`, `PRIVATE KEY`, `PUBLIC KEY`. */
  kind: string;
  /** What it has: a DER. */
  der: Uint8Array<ArrayBuffer>;
}

/** What there is in a PEM, in its order. What is around it is passed over, as openssl does. */
export function readPem(text: string): PemBlock[] {
  const blocks = text.matchAll(/-----BEGIN ([A-Z0-9 ]+)-----([\s\S]*?)-----END \1-----/g);
  return Array.from(blocks).flatMap(([, kind = "", body = ""]) => {
    const der = fromBase64(body);
    return der === undefined || der.length === 0 ? [] : [{ kind, der }];
  });
}

/** Reads the head of a value of a DER: its tag, and where what it has begins and ends. */
function valueAt(der: Uint8Array, at: number): { tag: number; from: number; to: number } {
  const first = der[at + 1] ?? 0;
  // Up to 0x7f it is the length. From there on, how many bytes the length has.
  const bytes = first < 0x80 ? 0 : first - 0x80;
  const length =
    bytes === 0
      ? first
      : der.subarray(at + 2, at + 2 + bytes).reduce((sum, byte) => sum * 256 + byte, 0);
  const from = at + 2 + bytes;
  return { tag: der[at] ?? 0, from, to: from + length };
}

/**
 * The serial number of a certificate, or `undefined` if it is not one. In RFC 5280 a Certificate begins with its
 * TBSCertificate, and that with the version, which may not be there, and the serial number.
 */
export function serialNumberOf(der: Uint8Array): Uint8Array | undefined {
  const certificate = valueAt(der, 0);
  const signed = valueAt(der, certificate.from);
  const first = valueAt(der, signed.from);
  const number = first.tag === 0xa0 ? valueAt(der, first.to) : first;
  const found =
    certificate.tag === 0x30 &&
    certificate.to === der.length &&
    signed.tag === 0x30 &&
    number.tag === 0x02 &&
    number.to > number.from &&
    number.to <= signed.to;
  if (!found) return undefined;
  // A zero before it says that it is not negative. It is of the encoding, and nobody writes it.
  const sign = der[number.from] === 0 && number.to - number.from > 1 ? 1 : 0;
  return der.subarray(number.from + sign, number.to);
}

/** What each PEM is for KMIP: the object, and how its bytes are written (the *Key Format Type* of a key). */
const objects: Readonly<Record<string, { tag: string; format: string }>> = {
  CERTIFICATE: { tag: "Certificate", format: "X_509" },
  "EC PRIVATE KEY": { tag: "PrivateKey", format: "ECPrivateKey" },
  "PRIVATE KEY": { tag: "PrivateKey", format: "PKCS_8" },
  "PUBLIC KEY": { tag: "PublicKey", format: "X_509" },
  "RSA PRIVATE KEY": { tag: "PrivateKey", format: "PKCS_1" },
  "RSA PUBLIC KEY": { tag: "PublicKey", format: "PKCS_1" },
};

/** The kinds of PEM that an object of KMIP may come in, by its tag. None if it is not a certificate nor a key of a pair. */
export const pemsOf = (tag: string) =>
  Object.keys(objects).filter((kind) => objects[kind]?.tag === tag);

/** What a PEM has, as an object of KMIP under its tag. `bytes` is its hexadecimal. `undefined` if it is of no object. */
export function kmipObject({
  kind,
  bytes,
}: {
  kind: string;
  bytes: string;
}): { tag: string; object: KmipValues } | undefined {
  const known = objects[kind];
  if (known === undefined) return undefined;
  const { tag, format } = known;
  return {
    tag,
    object:
      tag === "Certificate"
        ? { CertificateType: format, CertificateValue: bytes }
        : { KeyBlock: { KeyFormatType: format, KeyValue: { KeyMaterial: bytes } } },
  };
}
