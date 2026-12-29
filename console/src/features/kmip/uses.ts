/** What a key is used for on a small text, or what is asked of the server with none, and what each asks for. */
interface Use {
  /** What the key has to be, and what it has to let be done with it. Without it, there is no key. */
  key?: { types: readonly string[]; usage: string };
  /** The bytes that it needs, by their tag. */
  asks: readonly string[];
  /** Those that it may have. */
  may: readonly string[];
  /** What may be said of how, of the *Cryptographic Parameters*. What nobody says is what the key has written. */
  parameters: readonly string[];
  /** What undoes it, or says whether it is right: what it gave and what it was given can be taken there. */
  opposite?: string;
  /** Only an active key does it. The rest may still be done with one that was, by a client that is let. */
  protects?: boolean;
}

const toEncrypt = [
  "BlockCipherMode",
  "PaddingMethod",
  "HashingAlgorithm",
  "MaskGeneratorHashingAlgorithm",
];
const toSign = ["DigitalSignatureAlgorithm", "HashingAlgorithm", "PaddingMethod"];

export const uses = {
  Encrypt: {
    key: { types: ["SymmetricKey", "PublicKey"], usage: "Encrypt" },
    asks: ["Data"],
    may: ["AuthenticatedEncryptionAdditionalData"],
    parameters: toEncrypt,
    opposite: "Decrypt",
    protects: true,
  },
  Decrypt: {
    key: { types: ["SymmetricKey", "PrivateKey"], usage: "Decrypt" },
    asks: ["Data"],
    may: ["IVCounterNonce", "AuthenticatedEncryptionTag", "AuthenticatedEncryptionAdditionalData"],
    parameters: toEncrypt,
    opposite: "Encrypt",
  },
  Sign: {
    key: { types: ["PrivateKey"], usage: "Sign" },
    asks: ["Data"],
    may: [],
    parameters: toSign,
    opposite: "SignatureVerify",
    protects: true,
  },
  SignatureVerify: {
    key: { types: ["PublicKey"], usage: "Verify" },
    asks: ["Data", "SignatureData"],
    may: [],
    parameters: toSign,
  },
  MAC: {
    key: { types: ["SymmetricKey"], usage: "MACGenerate" },
    asks: ["Data"],
    may: [],
    parameters: ["CryptographicAlgorithm"],
    opposite: "MACVerify",
    protects: true,
  },
  MACVerify: {
    key: { types: ["SymmetricKey"], usage: "MACVerify" },
    asks: ["Data", "MACData"],
    may: [],
    parameters: ["CryptographicAlgorithm"],
  },
  Hash: { asks: ["Data"], may: [], parameters: ["HashingAlgorithm"] },
  RNGRetrieve: { asks: ["DataLength"], may: [], parameters: [] },
} as const satisfies Record<string, Use>;

export type UseName = keyof typeof uses;
/** The operations that have a form for a small text. */
export const small = Object.keys(uses) as UseName[];

/** The same with the types that a screen reads: whichever it is. */
export const asksOf = (name: UseName): Use => uses[name];

/**
 * What can be asked for again with nothing lost if nobody answered: it makes no object and changes none. One that is not
 * here is taken for one that does.
 */
export const changesNothing: ReadonlySet<string> = new Set([
  ...small,
  "Check",
  "DiscoverVersions",
  "Export",
  "Get",
  "GetAttributeList",
  "GetAttributes",
  "GetConstraints",
  "Locate",
  "Ping",
  "Query",
]);

const lettersOf = (identifier: string) => identifier.replace(/[\s-]/g, "").toLowerCase();
const isUuid = /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i;

/**
 * An identifier as it was written or pasted, without the spaces that came with it. Its dashes are put back only if it is
 * that of an object that is known: another server may have given one that has none.
 */
export function identifierOf(text: string, known: readonly { id: string }[] = []): string {
  const written = text.trim();
  if (known.some(({ id }) => id === written)) return written;
  const same = known.find(({ id }) => lettersOf(id) === lettersOf(written));
  const joined = written.replace(/\s/g, "");
  return same?.id ?? (isUuid.test(joined) ? joined : written);
}
