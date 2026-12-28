/*
 * What the operations of KMIP let a client do. The specification has them in one list, by the alphabet, so they are
 * put in groups by what it says that each does (KMIP 3.0, 6.1):
 *
 * - `read`: finds an object, or gives what is known of it.
 * - `take`: "returns the Managed Object", which is the key itself.
 * - `make`: there is an object more: generated, derived, or brought by the client.
 * - `change`: another attribute or another state of an object that is there.
 * - `use`: "using a Managed Cryptographic Object as the key for the operation".
 * - `destroy`: the key is gone, and with Obliterate all of the object.
 * - `letIn`: who gets in: users, their groups and credentials, and tickets.
 * - `rules`: what "will be applied to Managed Objects", and not to those of the client alone.
 * - `server`: it is about no object: what the server is, a hash, random bytes, a request that was made before.
 */
const groups = {
  read: ["Locate", "Check", "GetAttributes", "GetAttributeList", "ObtainLease", "Validate"],
  take: ["Get", "Export"],
  make: [
    "Create",
    "CreateKeyPair",
    "Register",
    "Import",
    "ReKey",
    "ReKeyKeyPair",
    "DeriveKey",
    "Certify",
    "ReCertify",
    "CreateSplitKey",
    "JoinSplitKey",
  ],
  change: [
    "AddAttribute",
    "SetAttribute",
    "ModifyAttribute",
    "AdjustAttribute",
    "DeleteAttribute",
    "Activate",
    "Deactivate",
    "Revoke",
    "Archive",
    "Recover",
  ],
  use: [
    "Encrypt",
    "Decrypt",
    "Sign",
    "SignatureVerify",
    "MAC",
    "MACVerify",
    "Encapsulate",
    "Decapsulate",
    "GetUsageAllocation",
  ],
  destroy: ["Destroy", "Obliterate"],
  letIn: [
    "CreateUser",
    "CreateGroup",
    "CreateCredential",
    "Login",
    "DelegatedLogin",
    "Logout",
    "ReProvision",
  ],
  rules: ["SetDefaults", "SetConstraints"],
  server: [
    "Query",
    "DiscoverVersions",
    "Ping",
    "Log",
    "Interop",
    "Hash",
    "RNGRetrieve",
    "RNGSeed",
    "GetConstraints",
    "SetEndpointRole",
    "Cancel",
    "Poll",
    "Process",
    "QueryAsynchronousRequests",
  ],
} as const;

/** `other` is what is in none: *PKCS#11*, which may be anything, *Notify* and *Put*, which only a server asks for, and what is new. */
export type Group = keyof typeof groups | "other";

const known = Object.entries(groups) as [Exclude<Group, "other">, readonly string[]][];

/** The operations of a client by what they let it do, always in the same order. A group may have none. */
export function inGroups(operations: readonly string[]): { group: Group; operations: string[] }[] {
  const isKnown = new Set(known.flatMap(([, names]) => names));
  return [
    ...known.map(([group, names]) => ({
      group,
      operations: names.filter((name) => operations.includes(name)),
    })),
    { group: "other", operations: operations.filter((name) => !isKnown.has(name)) },
  ];
}

/** What `process_with_keys` opens: without one of them, that permission is of no use. */
const opens = ["Decrypt", "SignatureVerify", "MACVerify"];

export const opensSomething = (operations: readonly string[]) =>
  opens.some((name) => operations.includes(name));
