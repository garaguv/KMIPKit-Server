// Writes api/kmip.openapi.json, where each operation of KMIP 3.0 has its address in the API of the console and the
// schemas of what it takes and gives (decision 0104), from the description that the server gives of them
// (api/examples/v1/kmip/description.GET.json). With --check it writes nothing and fails if the file is another.
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

import { Validator } from "@seriousme/openapi-schema-validator";

import type { components } from "../src/api/schema.ts";
import { api, type Contract, readContract, type Schema } from "./contract.ts";

type Kmip = components["schemas"]["KmipDescription"];
type Form = components["schemas"]["KmipValue"];
type Field = Pick<Kmip["operations"][number]["request"][number], "tag" | "values" | "summary"> &
  Partial<Record<"required" | "repeated" | "secret", boolean>>;

const schemaOf = (name: string): Schema => ({ $ref: `#/components/schemas/${name}` });

/** 2^52: from here on a number is written in hexadecimal, because a program may read it as another. */
const exact = 2 ** 52;

/** What the table of the decision says of each type of KMIP, under a name of its own. No structure nor enumeration has it. */
const plain: Readonly<Record<string, Schema>> = {
  Bytes: { type: "string", pattern: "^([0-9A-Fa-f]{2})*$", description: "Hexadecimal digits." },
  Date: { type: "string", format: "date-time", description: "RFC 3339, with its time zone." },
  Number: {
    oneOf: [
      { type: "integer", minimum: 1 - exact, maximum: exact - 1 },
      { type: "string", pattern: "^0x[0-9A-Fa-f]+$" },
    ],
    description: "One of 2^52 or more is its hexadecimal, as in the JSON of KMIP.",
  },
};

const simple: Readonly<Partial<Record<Form["type"], Schema>>> = {
  Integer: { type: "integer", minimum: -(2 ** 31), maximum: 2 ** 31 - 1 },
  Interval: { type: "integer", minimum: 0, maximum: 2 ** 32 - 1, description: "In seconds." },
  LongInteger: schemaOf("Number"),
  BigInteger: schemaOf("Number"),
  DateTimeExtended: schemaOf("Number"),
  Boolean: { type: "boolean" },
  ByteString: schemaOf("Bytes"),
  DateTime: schemaOf("Date"),
};

/** A value of one type: what it is made of, or its row of the table. */
const formOf = ({ type, of }: Form): Schema =>
  of === "@attributes"
    ? schemaOf("Attributes")
    : of === "@attribute"
      ? schemaOf(type === "Structure" ? "Attribute" : "AttributeName")
      : of !== null
        ? schemaOf(of)
        : (simple[type] ?? { type: "string" });

/** What a JSON may be, for a value to be taken for one of the first type that can be it. */
const kindOf = ({ type, of }: Form) =>
  type === "Integer" && of !== null
    ? "list"
    : /^(?:Integer|LongInteger|BigInteger|Interval|DateTimeExtended)$/.test(type)
      ? "number"
      : type === "Boolean"
        ? "boolean"
        : "text";

/** A value of any of the types that its field may have: alone if it is taken for what it is, and if not with its type. */
function valueOf(forms: readonly Form[]): Schema {
  const [form, another] = forms;
  if (form !== undefined && another === undefined) return formOf(form);
  const taken = new Set<string>();
  return {
    anyOf: forms.flatMap((it) => {
      if (it.type === "Structure") return formOf(it);
      if (!taken.has(kindOf(it))) {
        taken.add(kindOf(it));
        return formOf(it);
      }
      return {
        type: "object",
        required: ["type", "value"],
        properties: { type: { type: "string", const: it.type }, value: formOf(it) },
        additionalProperties: false,
      };
    }),
  };
}

function fieldOf({ values, repeated, secret, summary }: Field): Schema {
  const value = valueOf(values);
  return {
    ...(repeated === true ? { type: "array", items: value } : value),
    ...(summary !== null && { description: summary }),
    ...(secret === true && { "x-secret": true }),
  };
}

/** Some fields as an object: those of a request, of an answer or of a structure. One of them may be any object of KMIP, which goes under its own tag. */
export function objectOf(kmip: Kmip, fields: readonly Field[]): Schema {
  const named = fields.flatMap(({ tag, ...field }) => (tag === null ? [] : { ...field, tag }));
  const required = named.filter((it) => it.required).map(({ tag }) => tag);
  const objects = named.length < fields.length ? kmip.objects : [];
  return {
    type: "object",
    ...(required.length > 0 && { required }),
    properties: Object.fromEntries([
      ...named.map((field) => [field.tag, fieldOf(field)] as const),
      ...objects.map(({ tag, structure }) => [tag, schemaOf(structure)] as const),
    ]),
    ...(objects.length > 0 && { oneOf: objects.map(({ tag }) => ({ required: [tag] })) }),
    additionalProperties: false,
  };
}

/** The attributes. One that an object has once may be two dates in a *Locate*. */
function attributesOf({ attributes }: Kmip): Schema {
  const twice = { type: "array", items: schemaOf("Date"), minItems: 2, maxItems: 2 };
  const properties = attributes.map(({ many, ...it }) => {
    const { description, ...value } = fieldOf({ ...it, repeated: many });
    const isDate = !many && it.values[0]?.type === "DateTime";
    return [it.tag, { ...(isDate ? { anyOf: [value, twice] } : value), description }] as const;
  });
  return {
    type: "object",
    description:
      "Any number of attributes. In a *Locate* a date may be a list of two: from one to the other.",
    properties: Object.fromEntries(properties),
    additionalProperties: false,
  };
}

/** The names of an enumeration or of the bits of a mask. */
const namesOf = (list: string[]): Schema => ({
  type: "string",
  anyOf: [{ enum: list }, { pattern: "^0x[0-9A-Fa-f]{8}$" }],
  description: "One that the standard gives no name to is its number, in hexadecimal.",
});

/** The document, for a version of KMIP. What is not of KMIP is as the contract has it. */
export function kmipDocument(kmip: Kmip, { info, components, ...contract }: Contract) {
  const { Problem, Finding, Sentence } = components.schemas;
  const answer = (description: string, type: string, schema: Schema) => ({
    description,
    content: { [type]: { schema } },
  });
  return {
    openapi: "3.1.0",
    info: {
      title: "The operations of KMIP in the API of the console",
      version: info.version,
      summary: `Each operation of KMIP ${kmip.version}, with what it takes and what it gives.`,
      description:
        "Made from what the server says of each operation (`describeKmip`): do not edit it. It is `askKmip` of `openapi.yaml`, " +
        "whose head says what holds for every call: who asks, the header `X-KMIPKit-Console: 1`, the errors. This server may " +
        "not do all of them, and `getKmip` says which it does for whoever asks. With `?version=2.0` or `?version=2.1` they are those " +
        "of that version, whose fields may be others.",
      license: info.license,
    },
    servers: contract.servers,
    security: contract.security,
    tags: [{ name: "kmip", description: "The operations of KMIP, asked by who is signed in." }],
    paths: Object.fromEntries(
      kmip.operations.map(({ name, summary, request, response }) => [
        `/kmip/operations/${name}`,
        {
          post: {
            operationId: name,
            summary,
            tags: ["kmip"],
            requestBody: {
              required: true,
              content: { "application/json": { schema: objectOf(kmip, request) } },
            },
            responses: {
              "200": answer("It is done.", "application/json", objectOf(kmip, response)),
              default: answer(
                "It was not done. `code` says why.",
                "application/problem+json",
                schemaOf("Problem"),
              ),
            },
          },
        },
      ]),
    ),
    components: {
      securitySchemes: components.securitySchemes,
      schemas: {
        Attributes: attributesOf(kmip),
        Attribute: {
          ...objectOf(kmip, kmip.attributes),
          description:
            "One attribute, and one value of it: no list, though an object may have several.",
          minProperties: 1,
          maxProperties: 1,
        },
        AttributeName: { type: "string", enum: kmip.attributes.map(({ tag }) => tag) },
        ...plain,
        ...Object.fromEntries<Schema>([
          ...Object.entries(kmip.structures).map(([name, it]) => [name, objectOf(kmip, it)]),
          ...Object.entries(kmip.enumerations).map(([name, it]) => [name, namesOf(it)]),
          ...Object.entries(kmip.masks).map(([name, it]) => [
            name,
            { type: "array", items: namesOf(it) },
          ]),
        ]),
        Problem,
        Finding,
        Sentence,
      },
    },
  };
}

/** The document of the examples as they are now. */
export const ourDocument = (contract = readContract()) =>
  kmipDocument(
    JSON.parse(readFileSync(join(api, "examples/v1/kmip/description.GET.json"), "utf8")) as Kmip,
    contract,
  );

if (import.meta.main) {
  const file = join(api, "kmip.openapi.json");
  const document = ourDocument();
  const text = `${JSON.stringify(document, null, 2)}\n`;
  const { valid, errors } = await new Validator().validate(structuredClone(document));
  const count = Object.keys(document.paths).length;
  if (!valid) {
    console.error(`kmip:openapi: it is not OpenAPI 3.1: ${JSON.stringify(errors).slice(0, 2000)}`);
    process.exitCode = 1;
  } else if (!process.argv.includes("--check")) {
    writeFileSync(file, text);
    console.log(`kmip:openapi: api/kmip.openapi.json is written, with ${count} operations`);
  } else if (existsSync(file) && readFileSync(file, "utf8") === text) {
    console.log(`check:kmip: api/kmip.openapi.json has the ${count} operations of the description`);
  } else {
    console.error(
      "check:kmip: api/kmip.openapi.json is old: run `npm run kmip:openapi` and commit it",
    );
    process.exitCode = 1;
  }
}
