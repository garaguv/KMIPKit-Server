import type { Sentence } from "./sentence";

/*
 * What an operation of KMIP takes and gives, as plain values, and the attributes of an object, which come in the JSON
 * of the standard (KMIP Profiles 3.0, 5.5.1). No operation nor attribute is here: what each has is in the
 * description of KMIP that the server gives (`describeKmip` in the contract). The server makes the messages.
 */

/** An item in the JSON of the standard. Without a type it is a structure. */
export interface KmipItem {
  tag: string;
  type?: string;
  value: string | number | boolean | KmipItem[];
}

/** A form that a value may have: its type, and the name of the enumeration, the mask or the structure that it is. */
export interface KmipForm {
  type: string;
  of: string | null;
}

/** A field of a payload or of a structure, as the description of KMIP has it. */
export interface KmipField {
  /** `null` for an object, whose tag is that of what it is. */
  tag: string | null;
  values: readonly KmipForm[];
  required?: boolean;
  repeated?: boolean;
  secret?: boolean;
  /** What it is, in a line. */
  summary?: Sentence | null;
}

/** Of the description of KMIP, what is needed to draw a form and to read the attributes of an object. */
export interface KmipTables {
  operations: readonly {
    name: string;
    request: readonly KmipField[];
    response: readonly KmipField[];
  }[];
  attributes: readonly (KmipField & { many: boolean })[];
  structures: Readonly<Record<string, readonly KmipField[]>>;
}

/** The fields of an operation, of its answer, of a structure or of `Attributes`, by their tag, in any order. */
export interface KmipValues {
  readonly [tag: string]: KmipValue | undefined;
}

/**
 * A value of KMIP as a program has it:
 *
 * - an enumeration, a text, an identifier: a text;
 * - a date: a `Date`, or its text with its time zone. When it is read, a text;
 * - bytes: their hexadecimal;
 * - a mask, as *Cryptographic Usage Mask*: the list of its names;
 * - a structure: its fields;
 * - a field that may be there several times: the list of its values;
 * - a value that is not of the usual type, with its type: `{ type: "NameReference", value: "payroll" }`.
 */
export type KmipValue =
  string | number | bigint | boolean | Date | KmipTyped | KmipValues | readonly KmipValue[];

export interface KmipTyped {
  readonly type: string;
  readonly value: KmipValue;
}

// A tag begins with a capital letter, so no structure has a field `type`.
export const isKmipTyped = (value: KmipValue): value is KmipTyped =>
  typeof value === "object" && "type" in value && "value" in value;

const isFields = (value: KmipValue): value is KmipValues =>
  typeof value === "object" &&
  !Array.isArray(value) &&
  !(value instanceof Date) &&
  !isKmipTyped(value);

/** What may be inside of a structure: the fields of its description, or any attribute. */
function fieldsOf(kmip: KmipTables, { of }: KmipForm): readonly KmipField[] {
  if (of === "@attributes" || of === "@attribute")
    return kmip.attributes.map(({ many, ...field }) => ({ ...field, repeated: many }));
  return kmip.structures[of ?? ""] ?? [];
}

/** Whether a structure can be this one: it has every field that is there. */
const holds = (kmip: KmipTables, form: KmipForm, tags: readonly string[]) => {
  const fields = fieldsOf(kmip, form);
  return tags.every((tag) => fields.some((field) => field.tag === tag));
};

const numbers = ["Integer", "LongInteger", "BigInteger", "Interval", "DateTimeExtended"];

/** The form that a value takes, of those that a field may have: the first that can hold it. */
export function kmipForm(
  kmip: KmipTables,
  values: readonly KmipForm[],
  value: KmipValue,
): KmipForm | undefined {
  if (isKmipTyped(value)) {
    const same = values.filter(({ type }) => type === value.type);
    return kmipForm(kmip, same, value.value) ?? same[0];
  }
  if (isFields(value)) {
    const structures = values.filter(({ type }) => type === "Structure");
    return structures.find((form) => holds(kmip, form, Object.keys(value))) ?? structures[0];
  }
  return values.find(({ type, of }) => {
    if (Array.isArray(value)) return type === "Integer" && of !== null;
    if (value instanceof Date) return type === "DateTime";
    if (typeof value === "boolean") return type === "Boolean";
    if (typeof value === "string") return type !== "Structure" && type !== "Boolean";
    return numbers.includes(type);
  });
}

// --- To write -------------------------------------------------------------------

/** From here on, a number of JSON may be read as another. */
const exact = 2n ** 52n;

/** A number, or its hexadecimal if it is too large: whole bytes, eight at a time, with its sign. */
function numberOf(value: number | bigint): number | string {
  const whole = BigInt(value);
  if (whole > -exact && whole < exact) return Number(whole);
  let bits = 64;
  while (BigInt.asIntN(bits, whole) !== whole) bits += 64;
  return `0x${BigInt.asUintN(bits, whole)
    .toString(16)
    .padStart(bits / 4, "0")}`;
}

/** Some values as they go in the JSON of the API: a date as a text, and a large number as one too. */
export function kmipJson(value: KmipValue | undefined): unknown {
  // KMIP has no fractions of a second.
  if (value instanceof Date) return value.toISOString().replace(/\.\d+/, "");
  if (typeof value === "number" || typeof value === "bigint") return numberOf(value);
  if (typeof value !== "object") return value;
  if (Array.isArray(value)) return (value as readonly KmipValue[]).map(kmipJson);
  return Object.fromEntries(
    Object.entries(value as KmipValues).map(([tag, inside]) => [tag, kmipJson(inside)]),
  );
}

/**
 * The operations that make no object and change none but, at most, how much it was used: they can be asked for again with
 * nothing lost if nobody answered. One that is not here is taken for one that does.
 */
export const kmipLooks: ReadonlySet<string> = new Set([
  "Check",
  "Decrypt",
  "DiscoverVersions",
  "Encrypt",
  "Export",
  "Get",
  "GetAttributeList",
  "GetAttributes",
  "GetConstraints",
  "Hash",
  "Locate",
  "MAC",
  "MACVerify",
  "Ping",
  "Query",
  "RNGRetrieve",
  "Sign",
  "SignatureVerify",
]);

/** The operations that make a user, a group or a credential: they are of their client, and not among the objects. */
export const makesNoObject: ReadonlySet<string> = new Set([
  "CreateCredential",
  "CreateGroup",
  "CreateUser",
]);

// --- To read --------------------------------------------------------------------

/** What there is in some values, at the names of some fields one inside of another. */
export const kmipAt = (value: KmipValue | undefined, ...path: string[]): KmipValue | undefined =>
  path.reduce(
    (there, tag) => (there !== undefined && isFields(there) ? there[tag] : undefined),
    value,
  );

function valueOf(kmip: KmipTables, field: KmipField | undefined, item: KmipItem): KmipValue {
  const type = item.type ?? "Structure";
  const same = field?.values.filter((form) => form.type === type) ?? [];
  const plain = plainOf(kmip, same, item.value);
  // If the value alone would be taken for one of another type, it says its own.
  return field === undefined || kmipForm(kmip, field.values, plain)?.type === type
    ? plain
    : { type, value: plain };
}

function plainOf(
  kmip: KmipTables,
  forms: readonly KmipForm[],
  value: KmipItem["value"],
): KmipValue {
  if (Array.isArray(value)) {
    const tags = value.map(({ tag }) => tag);
    const form = forms.find((it) => holds(kmip, it, tags)) ?? forms[0];
    return kmipValues(kmip, form === undefined ? [] : fieldsOf(kmip, form), value);
  }
  const isMask = forms.some(({ type, of }) => type === "Integer" && of !== null);
  if (!isMask) return value;
  return value === 0 ? [] : String(value).split("|");
}

function kmipValues(
  kmip: KmipTables,
  fields: readonly KmipField[],
  items: readonly KmipItem[],
): KmipValues {
  const values: Record<string, KmipValue> = {};
  for (const { tag } of items) {
    if (Object.hasOwn(values, tag)) continue;
    const field = fields.find((it) => it.tag === tag);
    const all = items.filter((it) => it.tag === tag).map((it) => valueOf(kmip, field, it));
    const [first] = all;
    // What the description does not know may be there several times too.
    values[tag] = field?.repeated === true || all.length > 1 || first === undefined ? all : first;
  }
  return values;
}

/** The attributes of an object as plain values: those of `getObject`, which gives them as items. */
export const kmipAttributes = (kmip: KmipTables, attributes: readonly KmipItem[]) =>
  kmipValues(kmip, fieldsOf(kmip, { type: "Structure", of: "@attributes" }), attributes);

/** A value in one line, to be read by a person: the names of a mask, or the fields of a structure, one after another. */
export function kmipText(value: KmipValue | undefined): string {
  if (value === undefined) return "";
  if (value instanceof Date) return value.toISOString();
  if (typeof value !== "object") return String(value);
  if (isKmipTyped(value)) return kmipText(value.value);
  if (isFields(value))
    return Object.entries(value)
      .map(([tag, inside]) => `${tag}: ${kmipText(inside)}`)
      .join(", ");
  return value.map(kmipText).join(", ");
}

/** The operations whose *Data* is made to be given to anybody: a ciphertext, a hash. */
const inTheClear: ReadonlySet<string> = new Set(["Encapsulate", "Encrypt", "Hash"]);

/**
 * The tags that may have a secret, which the page neither draws nor keeps: in the answer of one operation, or in any message.
 * The description says *Data* of every operation, because it is the same field: what Decrypt gives and what Encrypt gives.
 */
export function kmipSecrets(kmip: KmipTables, answerOf?: string): ReadonlySet<string> {
  const messages = kmip.operations.flatMap(({ name, request, response }) =>
    answerOf === undefined ? [request, response] : answerOf === name ? [response] : [],
  );
  const secrets = new Set(
    [...Object.values(kmip.structures), ...messages].flatMap((fields) =>
      fields.flatMap(({ tag, secret }) => (secret === true && tag !== null ? [tag] : [])),
    ),
  );
  if (answerOf !== undefined && inTheClear.has(answerOf)) secrets.delete("Data");
  return secrets;
}

/** An object that has no secret, though what is inside of it is called as what is inside of one that does. */
export const isPublic = (tag: string) =>
  tag === "PublicKey" || tag === "Certificate" || tag === "CertificateRequest";
