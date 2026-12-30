import type { KmipItem } from "#lib/kmip";

/** What the attributes are about, in the order in which they are read. */
export const groups = [
  "identity",
  "cryptography",
  "life",
  "protection",
  "counters",
  "rest",
] as const;
export type Group = (typeof groups)[number];

/** By the name of the standard, and the first that fits. */
const about: readonly [RegExp, Group][] = [
  [/Date$|^Rotate|^(State|LeaseTime|DeactivationReason|RevocationReason)$/, "life"],
  [/Counter$|^UsageLimits$/, "counters"],
  [
    /^(Sensitive|AlwaysSensitive|Extractable|NeverExtractable|Fresh|Protection.*|KeyValue.*)$/,
    "protection",
  ],
  [
    /^Cryptographic|^(CertificateLength|CertificateType|DigitalSignatureAlgorithm|Digest|KeyFormatType|KeyPartIdentifier|NISTKeyType|OpaqueDataType|QuantumSafe|RandomNumberGenerator|SplitKey.*)$/,
    "cryptography",
  ],
  [
    /UniqueIdentifier$|Name$|^Certificate(Subject|Issuer)|^X_509Certificate|^(ApplicationSpecificInformation|Comment|ContactInformation|CredentialType|Description|ObjectClass|ObjectGroup|ObjectType)$/,
    "identity",
  ],
];

export const groupOf = (tag: string): Group =>
  about.find(([names]) => names.test(tag))?.[1] ?? "rest";

/** What can be looked for in an attribute: its names, and what it is worth. Of a secret, only its name. */
function textOf({ tag, value }: KmipItem, secrets: ReadonlySet<string>): string {
  if (secrets.has(tag)) return tag;
  const worth = Array.isArray(value)
    ? value.map((inside) => textOf(inside, secrets)).join(" ")
    : String(value);
  return `${tag} ${worth}`;
}

const plain = (text: string) => text.replace(/\s+/g, "").toLowerCase();

/** Whether an attribute has a text. "usage mask" finds the Cryptographic Usage Mask: KMIP writes its names together. */
export const has = (item: KmipItem, text: string, secrets: ReadonlySet<string>) =>
  plain(textOf(item, secrets)).includes(plain(text));
