import type { Sentence } from "./sentence";

/*
 * A message of KMIP in the JSON of the standard (KMIP Profiles 3.0, 5.5.1), made of plain values and read into
 * them. No operation nor attribute is here: what each has, and in which order, is in the description of KMIP
 * that the server gives (`describeKmip` in the contract).
 */

/** An item, as it goes in the JSON. Without a type it is a structure. */
export interface KmipItem {
  tag: string;
  type?: string;
  value: string | number | boolean | KmipItem[];
}

interface Form {
  type: string;
  of: string | null;
}

interface Field {
  /** `null` for an object, whose tag is that of what it is. */
  tag: string | null;
  values: readonly Form[];
  repeated?: boolean;
  secret?: boolean;
}

/** Of the description of KMIP, what is needed to write a message and to read one. */
export interface KmipTables {
  version: string;
  operations: readonly {
    name: string;
    request: readonly Field[];
    response: readonly Field[];
  }[];
  attributes: readonly (Field & { many: boolean })[];
  objects: readonly { tag: string; structure: string }[];
  structures: Readonly<Record<string, readonly Field[]>>;
}

/** The fields of a payload, of a structure or of `Attributes`, by their tag. Their order is of no importance. */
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
const isTyped = (value: KmipValue): value is KmipTyped =>
  typeof value === "object" && "type" in value && "value" in value;

const isFields = (value: KmipValue): value is KmipValues =>
  typeof value === "object" && !Array.isArray(value) && !(value instanceof Date) && !isTyped(value);

/** What may be inside of a structure: the fields of its description, any attribute, or any object. */
function fieldsOf(kmip: KmipTables, { of }: Form): readonly Field[] {
  if (of === "@attributes" || of === "@attribute")
    return kmip.attributes.map(({ many, ...field }) => ({ ...field, repeated: many }));
  return of === null ? [] : withObjects(kmip, kmip.structures[of] ?? []);
}

/** The fields, with one for each object in the place of the one that may be any. */
const withObjects = (kmip: KmipTables, fields: readonly Field[]): readonly Field[] =>
  fields.flatMap((field) =>
    field.tag === null
      ? kmip.objects.map(({ tag, structure }) => ({
          ...field,
          tag,
          values: [{ type: "Structure", of: structure }],
        }))
      : [field],
  );

/** Whether a structure can be this one: it has every field that is there. */
const holds = (kmip: KmipTables, form: Form, tags: readonly string[]) => {
  const fields = fieldsOf(kmip, form);
  return tags.every((tag) => fields.some((field) => field.tag === tag));
};

const numbers = ["Integer", "LongInteger", "BigInteger", "Interval", "DateTimeExtended"];

/** The form that a value takes, of those that a field may have: the first that can hold it. */
function formOf(kmip: KmipTables, values: readonly Form[], value: KmipValue): Form | undefined {
  if (isTyped(value)) {
    const same = values.filter(({ type }) => type === value.type);
    return formOf(kmip, same, value.value) ?? same[0];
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

function itemOf(kmip: KmipTables, field: Field, tag: string, value: KmipValue): KmipItem {
  const form = formOf(kmip, field.values, value);
  if (form === undefined) throw new Error(`${tag} cannot have this value.`);
  const plain = isTyped(value) ? value.value : value;
  const { type } = form;
  if (isFields(plain)) return { tag, value: itemsOf(kmip, fieldsOf(kmip, form), plain, tag) };
  if (Array.isArray(plain)) return { tag, type, value: plain.length === 0 ? 0 : plain.join("|") };
  // KMIP has no fractions of a second.
  if (plain instanceof Date) return { tag, type, value: plain.toISOString().replace(/\.\d+/, "") };
  if (typeof plain === "number" || typeof plain === "bigint")
    return { tag, type, value: numberOf(plain) };
  return { tag, type, value: plain as string | boolean };
}

/** The items of some values, in the order of the fields, which KMIP asks for. */
function itemsOf(
  kmip: KmipTables,
  fields: readonly Field[],
  values: KmipValues,
  where: string,
): KmipItem[] {
  for (const [tag, value] of Object.entries(values))
    if (value !== undefined && !fields.some((field) => field.tag === tag))
      throw new Error(`${where} has no ${tag} in KMIP ${kmip.version}.`);
  return fields.flatMap((field) => {
    const { tag } = field;
    const value = tag === null ? undefined : values[tag];
    if (tag === null || value === undefined) return [];
    const several = field.repeated === true && Array.isArray(value);
    return (several ? (value as readonly KmipValue[]) : [value]).map((one) =>
      itemOf(kmip, field, tag, one),
    );
  });
}

const operationOf = (kmip: KmipTables, name: string) =>
  kmip.operations.find((operation) => operation.name === name);

/** The request message of one operation. It does not say who asks: the session does. */
export function kmipRequest(kmip: KmipTables, operation: string, values: KmipValues): KmipItem {
  const described = operationOf(kmip, operation);
  if (described === undefined)
    throw new Error(`This server does not have ${operation} in KMIP ${kmip.version}.`);
  const integer = (tag: string, value: number) => ({ tag, type: "Integer", value });
  const [major, minor] = kmip.version.split(".").map(Number);
  return {
    tag: "RequestMessage",
    value: [
      {
        tag: "RequestHeader",
        value: [
          {
            tag: "ProtocolVersion",
            value: [
              integer("ProtocolVersionMajor", major ?? 0),
              integer("ProtocolVersionMinor", minor ?? 0),
            ],
          },
          // KMIP 3.0 has it no more, and the others ask for it.
          ...(major === 2 ? [integer("BatchCount", 1)] : []),
        ],
      },
      {
        tag: "BatchItem",
        value: [
          { tag: "Operation", type: "Enumeration", value: operation },
          {
            tag: "RequestPayload",
            value: itemsOf(kmip, withObjects(kmip, described.request), values, operation),
          },
        ],
      },
    ],
  };
}

// --- To read --------------------------------------------------------------------

/** The first item with a tag inside of another, or inside of one that is inside, and so on. */
export const kmipChild = (item: KmipItem | undefined, ...path: string[]): KmipItem | undefined =>
  path.reduce(
    (there, tag) =>
      Array.isArray(there?.value) ? there.value.find((child) => child.tag === tag) : undefined,
    item,
  );

const textOf = (item: KmipItem | undefined) =>
  typeof item?.value === "string" ? item.value : undefined;

/** What a message says of its operation: `Success` or another *Result Status* and why, and its payload. */
export interface KmipReply {
  status: string;
  /** The *Result Reason*: `PermissionDenied`. */
  reason: string | undefined;
  message: Sentence | undefined;
  /** What the operation gives, as it came. There is none if it was not done. */
  payload: KmipItem[];
}

/** Reads the answer to a message of one operation. `undefined` if it is not one. */
export function kmipReply(message: KmipItem): KmipReply | undefined {
  const item = kmipChild(message, "BatchItem");
  const status = textOf(kmipChild(item, "ResultStatus"));
  if (status === undefined) return undefined;
  const payload = kmipChild(item, "ResponsePayload")?.value;
  return {
    status,
    reason: textOf(kmipChild(item, "ResultReason")),
    message: textOf(kmipChild(item, "ResultMessage")) as Sentence | undefined,
    payload: Array.isArray(payload) ? payload : [],
  };
}

function valueOf(kmip: KmipTables, field: Field | undefined, item: KmipItem): KmipValue {
  const type = item.type ?? "Structure";
  const same = field?.values.filter((form) => form.type === type) ?? [];
  const plain = plainOf(kmip, same, item.value);
  // If the value alone would be taken for one of another type, it says its own.
  return field === undefined || formOf(kmip, field.values, plain)?.type === type
    ? plain
    : { type, value: plain };
}

function plainOf(kmip: KmipTables, forms: readonly Form[], value: KmipItem["value"]): KmipValue {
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
  fields: readonly Field[],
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

/** The payload that an operation answers, as plain values. */
export const kmipPayload = (kmip: KmipTables, operation: string, payload: readonly KmipItem[]) =>
  kmipValues(kmip, withObjects(kmip, operationOf(kmip, operation)?.response ?? []), payload);

/** The attributes of an object as plain values: those of `getObject`, which gives them as items. */
export const kmipAttributes = (kmip: KmipTables, attributes: readonly KmipItem[]) =>
  kmipValues(kmip, fieldsOf(kmip, { type: "Structure", of: "@attributes" }), attributes);

/** A value in one line, to be read by a person: the names of a mask, or the fields of a structure, one after another. */
export function kmipText(value: KmipValue | undefined): string {
  if (value === undefined) return "";
  if (value instanceof Date) return value.toISOString();
  if (typeof value !== "object") return String(value);
  if (isTyped(value)) return kmipText(value.value);
  if (isFields(value))
    return Object.entries(value)
      .map(([tag, inside]) => `${tag}: ${kmipText(inside)}`)
      .join(", ");
  return value.map(kmipText).join(", ");
}

/** The tags that may have a secret, which the page neither draws nor keeps. */
export const kmipSecrets = (kmip: KmipTables): ReadonlySet<string> =>
  new Set(
    [
      ...Object.values(kmip.structures),
      ...kmip.operations.flatMap(({ request, response }) => [request, response]),
    ].flatMap((fields) =>
      fields.flatMap(({ tag, secret }) => (secret === true && tag !== null ? [tag] : [])),
    ),
  );
