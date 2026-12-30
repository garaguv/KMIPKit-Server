import { fromBase64, fromHex, toHex } from "./bytes";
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

interface DerValue {
  tag: number;
  /** Where what it has begins and ends. */
  from: number;
  to: number;
}

/** Reads the head of a value of a DER. */
function valueAt(der: Uint8Array, at: number): DerValue {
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

/** The values inside of another, one after another. None if they do not fill it. */
function valuesIn(der: Uint8Array, { from, to }: DerValue): DerValue[] {
  const values: DerValue[] = [];
  for (let at = from; at < to; at = values.at(-1)?.to ?? to) {
    const value = valueAt(der, at);
    if (value.to > to) return [];
    values.push(value);
  }
  return values;
}

/** The curves that have a key of `EC` here, by their OID, with their bits: those of NIST (RFC 5480), of Brainpool (RFC 5639) and secp256k1. */
const curves: Readonly<Record<string, number>> = {
  "2a8648ce3d030107": 256,
  "2b81040022": 384,
  "2b81040023": 521,
  "2b81040021": 224,
  "2b2403030208010107": 256,
  "2b240303020801010b": 384,
  "2b240303020801010d": 512,
  "2b8104000a": 256,
};

/** ML-KEM by its OID (RFC 9935), with the bits of each half as FIPS 203 writes it: its name says no length of a key. */
const mlKem: Readonly<Record<string, { algorithm: string; public: number; private: number }>> = {
  "608648016503040401": { algorithm: "ML_KEM_512", public: 6400, private: 13_056 },
  "608648016503040402": { algorithm: "ML_KEM_768", public: 9472, private: 19_200 },
  "608648016503040403": { algorithm: "ML_KEM_1024", public: 12_544, private: 25_344 },
};

/** What KMIP asks of a key besides its bytes, with the names of its JSON: `RSA` and 3072. */
export interface KeyFacts {
  algorithm: string;
  length: number;
}

/**
 * The algorithm and the length of the key that a PEM has: RSA, EC on a curve of `curves`, Ed25519 (RFC 8410) and ML-KEM.
 * `undefined` for any other, and for what is not a key: nothing is guessed.
 */
export function keyOf(kind: string, der: Uint8Array): KeyFacts | undefined {
  const inside = (value: DerValue | undefined) => (value === undefined ? [] : valuesIn(der, value));
  const hexOf = (value: DerValue | undefined) =>
    value === undefined ? "" : toHex(der.subarray(value.from, value.to));
  const rsa = (modulus: DerValue | undefined) => {
    const digits = hexOf(modulus).replace(/^0+/, "");
    const length = digits === "" ? 0 : BigInt(`0x${digits}`).toString(2).length;
    return modulus?.tag === 0x02 && length > 0 ? { algorithm: "RSA", length } : undefined;
  };
  const ec = (curve: DerValue | undefined) => {
    const length = curves[hexOf(curve)];
    return length === undefined ? undefined : { algorithm: "EC", length };
  };

  const whole = valueAt(der, 0);
  if (whole.tag !== 0x30 || whole.to !== der.length) return undefined;
  const parts = inside(whole);
  switch (kind) {
    case "RSA PUBLIC KEY":
      return rsa(parts[0]);
    // Before the modulus goes the version.
    case "RSA PRIVATE KEY":
      return rsa(parts[1]);
    case "EC PRIVATE KEY":
      return ec(inside(parts.find(({ tag }) => tag === 0xa0))[0]);
    case "PUBLIC KEY":
    case "PRIVATE KEY": {
      const half = kind === "PUBLIC KEY" ? "public" : "private";
      const [name, key] = half === "public" ? parts : parts.slice(1);
      const [oid, parameters] = inside(name);
      const post = mlKem[hexOf(oid)];
      if (post !== undefined) return { algorithm: post.algorithm, length: post[half] };
      if (hexOf(oid) === "2b6570") return { algorithm: "Ed25519", length: 256 };
      if (hexOf(oid) === "2a8648ce3d0201") return ec(parameters);
      if (hexOf(oid) !== "2a864886f70d010101" || key === undefined) return undefined;
      // The public one is in a BIT STRING, whose first byte says how many bits are left over.
      const numbers = inside(valueAt(der, key.from + (half === "public" ? 1 : 0)));
      return rsa(numbers[half === "public" ? 0 : 1]);
    }
    default:
      return undefined;
  }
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

/**
 * What a PEM has, as an object of KMIP under its tag, with the algorithm and the length of a key that `keyOf` knows.
 * `bytes` is its hexadecimal. `undefined` if it is of no object.
 */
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
  if (tag === "Certificate")
    return { tag, object: { CertificateType: format, CertificateValue: bytes } };
  const { algorithm, length } = keyOf(kind, fromHex(bytes) ?? new Uint8Array()) ?? {};
  return {
    tag,
    object: {
      KeyBlock: {
        KeyFormatType: format,
        KeyValue: { KeyMaterial: bytes },
        CryptographicAlgorithm: algorithm,
        CryptographicLength: length,
      },
    },
  };
}
