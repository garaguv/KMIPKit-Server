import type { Schemas } from "#api";
import { defaultTenant } from "#lib/tenant";

export type ObjectDetail = Schemas["ObjectDetail"];
type State = Schemas["State"];

/**
 * The state in which an operation leaves an object, by the one it is in: the table of KMIP 3.0 (section 4.67), whose
 * *Revoke* always compromises. What is not here is refused, *Wrong Key Lifecycle State*.
 */
export const leadsTo = {
  Activate: { PreActive: "Active" },
  Deactivate: { Active: "Deactivated" },
  Revoke: {
    PreActive: "Compromised",
    Active: "Compromised",
    Deactivated: "Compromised",
    Destroyed: "DestroyedCompromised",
  },
  Destroy: {
    PreActive: "Destroyed",
    Deactivated: "Destroyed",
    Compromised: "DestroyedCompromised",
  },
} as const satisfies Record<string, Partial<Record<State, State>>>;

export type ChangeOfState = keyof typeof leadsTo;
export type Operation = ChangeOfState | "Get" | "ReKey" | "ReKeyKeyPair";

export const stateAfter = (operation: Operation, state: State): State | undefined =>
  operation in leadsTo
    ? (leadsTo[operation as ChangeOfState] as Partial<Record<State, State>>)[state]
    : undefined;

/** Whether what it has may be told to nobody (decision 0103, point 8). A type that KMIP adds is, until it is written here. */
export const isSecret = ({ object_type }: ObjectDetail) =>
  object_type !== "Certificate" && object_type !== "PublicKey";

const isDestroyed = ({ state }: ObjectDetail) =>
  state === "Destroyed" || state === "DestroyedCompromised";

export const attribute = ({ attributes }: ObjectDetail, tag: string) =>
  attributes.find((it) => it.tag === tag)?.value;

const hasLink = ({ links }: ObjectDetail, kind: string) => links.some(({ type }) => type === kind);

/** Whether the server would do it to an object that is so, whoever asks: docs/objects.md. In the order in which they are offered. */
const fits: Record<Operation, (object: ObjectDetail, kmip: Schemas["Kmip"]) => boolean> = {
  Activate: ({ state }) => stateAfter("Activate", state) !== undefined,
  Get: (object, { secret_material }) =>
    !isDestroyed(object) &&
    !object.key_gone &&
    (secret_material || !isSecret(object)) &&
    attribute(object, "Sensitive") !== true &&
    attribute(object, "Extractable") !== false,
  ReKey: (object) =>
    object.object_type === "SymmetricKey" &&
    !isDestroyed(object) &&
    !hasLink(object, "ReplacementObjectLink"),
  ReKeyKeyPair: (object) =>
    object.object_type === "PrivateKey" &&
    !isDestroyed(object) &&
    hasLink(object, "PublicKeyLink") &&
    !hasLink(object, "ReplacementObjectLink"),
  Deactivate: ({ state }) => stateAfter("Deactivate", state) !== undefined,
  Revoke: ({ state }) => stateAfter("Revoke", state) !== undefined,
  Destroy: ({ state }) => stateAfter("Destroy", state) !== undefined,
};

/** Every operation that changes an object or takes it out, in the order in which they are offered. */
export const operations = Object.keys(fits) as Operation[];

/** What its type and its state allow, and this client may ask for of an object of its own. */
const allowed = (operation: Operation, object: ObjectDetail, kmip: Schemas["Kmip"]) =>
  kmip.operations.includes(operation) && fits[operation](object, kmip);

/** KMIP is asked as who is signed in, whose client is of `default`. One that was moved there may have left objects in another. */
export const isOf = ({ owner, tenant }: ObjectDetail, { client }: Schemas["Kmip"]) =>
  tenant === defaultTenant && owner === client;

/** What can be done to an object now. Of one of another client the server refuses it all, as if it were not there. */
export const offered = (object: ObjectDetail, kmip: Schemas["Kmip"]): Operation[] =>
  isOf(object, kmip) ? operations.filter((operation) => allowed(operation, object, kmip)) : [];

export type Refusal =
  | "active"
  | "keyGone"
  | "noPublicKey"
  | "noSecrets"
  | "notExtractable"
  | "notTheirs"
  | "otherTenant"
  | "replaced"
  | "sensitive";

/** Why one that is not offered is not, if who looks for it may wonder: what its state makes plain is not said. */
export function refusalOf(
  operation: Operation,
  object: ObjectDetail,
  kmip: Schemas["Kmip"],
): Refusal | undefined {
  const { object_type, state } = object;
  if (!kmip.operations.includes(operation)) return undefined;
  if (!isOf(object, kmip) && allowed(operation, object, kmip))
    return object.tenant === defaultTenant ? "notTheirs" : "otherTenant";
  if (operation === "Destroy") return state === "Active" ? "active" : undefined;
  if (isDestroyed(object)) return undefined;
  if (operation === "Get") {
    if (object.key_gone) return "keyGone";
    if (attribute(object, "Sensitive") === true) return "sensitive";
    if (attribute(object, "Extractable") === false) return "notExtractable";
    return isSecret(object) && !kmip.secret_material ? "noSecrets" : undefined;
  }
  const isReplaced =
    (operation === "ReKey" && object_type === "SymmetricKey") ||
    (operation === "ReKeyKeyPair" && object_type === "PrivateKey");
  if (!isReplaced) return undefined;
  if (hasLink(object, "ReplacementObjectLink")) return "replaced";
  return operation === "ReKeyKeyPair" && !hasLink(object, "PublicKeyLink")
    ? "noPublicKey"
    : undefined;
}

/** What a key does for a client, by the bit of its *Cryptographic Usage Mask* that lets it. */
const uses = [
  { operation: "Encrypt", bit: "Encrypt", protects: true },
  { operation: "Decrypt", bit: "Decrypt", protects: false },
  { operation: "Sign", bit: "Sign", protects: true },
  { operation: "SignatureVerify", bit: "Verify", protects: false },
  { operation: "MAC", bit: "MACGenerate", protects: true },
  { operation: "MACVerify", bit: "MACVerify", protects: false },
] as const;

/** The operations that the *Cryptographic Usage Mask* of the object lets, whatever its state is and whoever asks. */
export function usesOf(object: ObjectDetail) {
  const mask = attribute(object, "CryptographicUsageMask");
  const bits = typeof mask === "string" ? mask.split("|") : [];
  return uses.filter(({ bit }) => bits.includes(bit));
}

/** Why a use cannot be now; `onlySome` is that it can, for some clients. */
export type NoUse =
  | "destroyed"
  | "keyGone"
  | "noMore"
  | "notForClient"
  | "notTheirs"
  | "notYet"
  | "onlySome"
  | "otherTenant";

/**
 * What the object is used for, and why not now what cannot be. One that is no longer active may still undo what it did, for a
 * client whose configuration lets it (NIST SP 800-57, `process_with_keys`): which ones they are, nothing says here.
 */
export function usesNow(object: ObjectDetail, kmip: Schemas["Kmip"]) {
  const { state, tenant } = object;
  const whyNot = (operation: string, protects: boolean): NoUse | undefined => {
    // Of an object of another client the server refuses them all, and no other reason matters.
    if (!isOf(object, kmip)) return tenant === defaultTenant ? "notTheirs" : "otherTenant";
    if (!kmip.operations.includes(operation)) return "notForClient";
    if (isDestroyed(object)) return "destroyed";
    if (object.key_gone) return "keyGone";
    if (state === "Active") return undefined;
    if (state === "PreActive") return "notYet";
    return protects ? "noMore" : "onlySome";
  };
  return usesOf(object).map(({ operation, protects }) => ({
    operation,
    why: whyNot(operation, protects),
  }));
}

/** Whether it cannot be undone and stops, opens or destroys something: then its name is typed. */
export const isDangerous = (operation: Operation, object: ObjectDetail) =>
  operation === "Get"
    ? isSecret(object)
    : operation === "Deactivate" || operation === "Revoke" || operation === "Destroy";

// --- The attributes ---------------------------------------------------------------

type Described = Schemas["KmipAttribute"];

/** Whether its state lets a client write an attribute, by the `change` of its description. */
const inTime = ({ change }: Described, { state }: ObjectDetail) =>
  change === "pre_active"
    ? state === "PreActive"
    : change === "in_use"
      ? state === "PreActive" || state === "Active"
      : true;

/** Those that a client may give to an object that is so. One that has a value already is there only if it may have several. */
export const addable = (object: ObjectDetail, description: Schemas["KmipDescription"]) =>
  description.attributes
    .filter(
      (it) =>
        it.set_by === "client" &&
        inTime(it, object) &&
        (it.many || attribute(object, it.tag) === undefined),
    )
    .sort((one, other) => one.tag.localeCompare(other.tag));

/** Those that change one way only (sections 4.26 and 4.61), with the value from which there is no way back. */
const noWayBack: Readonly<Record<string, boolean>> = { Extractable: false, Sensitive: true };

/** Whether a client may change this value. A date that has come is not changed any more. */
export const isChangeable = (
  object: ObjectDetail,
  described: Described,
  { tag, value }: Schemas["KmipItem"],
) =>
  described.change !== "never" &&
  inTime(described, object) &&
  noWayBack[tag] !== value &&
  !(described.change === "in_use" && typeof value === "string" && Date.parse(value) <= Date.now());
