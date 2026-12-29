import type { Schemas } from "#api";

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
 * The description with the attributes that the form of an operation may offer. What only the server writes is looked for with
 * a *Locate*, and comes with an object of another server; everywhere else it would be refused.
 */
export function offeredIn(
  description: Schemas["KmipDescription"],
  operation: string,
): Schemas["KmipDescription"] {
  if (operation === "Locate" || operation === "Import") return description;
  const mayBe = ({
    set_by: by,
    change,
    delete: mayGo,
  }: Schemas["KmipDescription"]["attributes"][number]) => {
    if (operation === "AddAttribute") return by === "client";
    if (operation === "DeleteAttribute") return mayGo;
    if (/^(Modify|Set|Adjust)Attribute$/.test(operation))
      return by !== "server" && change !== "never";
    return by !== "server";
  };
  return { ...description, attributes: description.attributes.filter(mayBe) };
}

/** What KMIP calls an object and this console does not show with the others: they are of their client. */
const ofTheClient = /^(User|Group|.*Credential)$/;
export const isOfTheClient = (type: string) => ofTheClient.test(type);
