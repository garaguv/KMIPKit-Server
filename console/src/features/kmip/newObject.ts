import type { KmipValues } from "#lib/kmip";
import type { Schemas } from "#api";

/** An algorithm that the backend has, and the lengths of its keys. None is any. */
export interface Algorithm {
  name: string;
  lengths: readonly number[];
}

/** The lengths that say a curve of `EC` by themselves. Another, such as 512, is of curves that are asked for by their name. */
const curveLengths = [224, 256, 384, 521];

/** What the backend says that it does with the keys of a class, of what KMIP has a name for. */
export function algorithmsFor(
  supports: Schemas["Plugin"]["capabilities"]["supports"],
  call: "CreateKey" | "CreateKeyPair" | "ImportKey",
  keyClass: "Symmetric" | "Private",
  names: readonly string[],
  rsaBits: number,
): Algorithm[] {
  const found = new Map<string, Algorithm>();
  for (const { call: own, class: ownClass, algorithm, lengths } of supports) {
    if (own !== call || (ownClass !== null && ownClass !== keyClass)) continue;
    for (const name of names.filter((it) => algorithm === null || it === algorithm)) {
      const allowed = lengths.filter((it) =>
        name === "RSA" ? it <= rsaBits : name !== "EC" || curveLengths.includes(it),
      );
      // Any length is another thing than none that the server lets.
      if (!found.has(name) && (lengths.length === 0 || allowed.length > 0))
        found.set(name, { name, lengths: allowed });
    }
  }
  return [...found.values()];
}

/** The length to begin with: 256 is what is recommended of what a symmetric key and a curve have, and 3072 of RSA. */
export const lengthFor = ({ name, lengths }: Algorithm) => {
  const usual = name === "RSA" ? 3072 : (ofHmac[name]?.[0] ?? 256);
  return lengths.length === 0 || lengths.includes(usual) ? usual : lengths.at(-1);
};

/** What a symmetric key of an algorithm is made for: a MAC, or to encrypt. */
export const usesFor = (algorithm: string) =>
  algorithm.startsWith("HMAC") ? ["MACGenerate", "MACVerify"] : ["Encrypt", "Decrypt"];

/** How a key encrypts, if nobody says another thing. With `none` nothing is written on the key, and each request has to say it. */
export type Mode = "CBC" | "CTR" | "GCM" | "none";

/** The modes to choose from for the keys of an algorithm that encrypts by blocks; the first is the one to begin with. */
export const modesFor = (algorithm: string): readonly Mode[] =>
  algorithm === "AES" ? ["GCM", "CBC", "CTR", "none"] : algorithm === "DES3" ? ["CBC", "none"] : [];

/** What is written on the key for a mode: with it alone, *Encrypt* has all it needs. */
export const writtenFor = (mode: Mode | undefined): KmipValues | undefined =>
  mode === undefined || mode === "none"
    ? undefined
    : { BlockCipherMode: mode, PaddingMethod: mode === "CBC" ? "PKCS5" : undefined };

/** The lengths that a key of an HMAC has most often: that of its hash (RFC 2104, 3), and that of its block. */
const ofHmac: Readonly<Record<string, readonly number[]>> = {
  HMAC_SHA1: [160, 512],
  HMAC_SHA224: [224, 512],
  HMAC_SHA256: [256, 512],
  HMAC_SHA384: [384, 1024],
  HMAC_SHA512: [512, 1024],
  HMAC_SHA3_224: [224, 1152],
  HMAC_SHA3_256: [256, 1088],
  HMAC_SHA3_384: [384, 832],
  HMAC_SHA3_512: [512, 576],
};
/** The lengths to offer first where any goes. */
export const usualLengths = ({ name, lengths }: Algorithm) =>
  lengths.length === 0 ? (ofHmac[name] ?? []) : [];

/** The name of ML-KEM says all of its key, and its two halves have different lengths: a request says none. */
export const saysItsLength = (algorithm: string) => algorithm.startsWith("ML_");

/** What a pair is for. */
export type Purpose = "sign" | "encrypt" | "agree";

/** What each half may be used for. */
export const purposes: Readonly<Record<Purpose, { private: string[]; public: string[] }>> = {
  sign: { private: ["Sign"], public: ["Verify"] },
  encrypt: { private: ["Decrypt"], public: ["Encrypt"] },
  agree: { private: ["KeyAgreement"], public: ["KeyAgreement"] },
};

/** What a pair of an algorithm can be for. Of one that is not known here, the backend says it. */
export const purposesOf = (algorithm: string): Purpose[] =>
  saysItsLength(algorithm)
    ? ["agree"]
    : algorithm === "Ed25519"
      ? ["sign"]
      : algorithm === "EC"
        ? ["sign", "agree"]
        : ["sign", "encrypt", "agree"];

const mgf1 = { MaskGenerator: "MGF1", MaskGeneratorHashingAlgorithm: "SHA_256" };

/**
 * How a pair is used if nobody says another thing, which is written on its keys: what docs/signatures.md and
 * docs/crypt.md recommend. `undefined` if there is nothing to say.
 */
export function parametersOf(
  algorithm: string,
  length: number | undefined,
  purpose: Purpose,
): KmipValues | undefined {
  if (algorithm === "RSA" && purpose === "sign")
    return { PaddingMethod: "PSS", HashingAlgorithm: "SHA_256", SaltLength: 32, ...mgf1 };
  if (algorithm === "RSA" && purpose === "encrypt")
    return { PaddingMethod: "OAEP", HashingAlgorithm: "SHA_256", ...mgf1 };
  if (algorithm !== "EC" || purpose !== "sign") return undefined;
  const hash = { 224: "SHA_256", 256: "SHA_256", 384: "SHA_384", 521: "SHA_512" }[length ?? 0];
  return hash === undefined ? undefined : { HashingAlgorithm: hash };
}

/** The bits of a symmetric key: of each byte of one of DES, one bit is not of the key. */
export const bitsOf = (algorithm: string, hexadecimal: string) =>
  (hexadecimal.length / 2) * (/^DES3?$/.test(algorithm) ? 7 : 8);

/** What an object is for who reads: a language says each in its own words. */
export type Kind = "certificate" | "key" | "secret";
export const kindOf = (objectType: string): Kind =>
  objectType === "Certificate" ? "certificate" : objectType === "SecretData" ? "secret" : "key";

/** When an object may begin to be used. */
export interface When {
  /** `later`, when somebody activates it, is how KMIP makes it if nothing is said, and what a form begins with. */
  kind: "later" | "now" | "date";
  /** The one that was chosen. */
  date?: string | undefined;
}

/** The *Activation Date*. With none, it waits for somebody to activate it. */
export const activationOf = ({ kind, date }: When) =>
  kind === "now" ? new Date() : kind === "date" ? date : undefined;

/** An empty text is that nothing is said. */
export const said = (text: string) => (text === "" ? undefined : text);

/** An attribute that an object may have several times goes in a list, with one too. */
export const one = <Value>(value: Value | undefined) => (value === undefined ? undefined : [value]);

/** Whether something that is written is not what there was before, though it was changed and changed back. */
export const differs = (now: unknown, before: unknown) =>
  JSON.stringify(now) !== JSON.stringify(before);
