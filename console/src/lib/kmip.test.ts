import { expect, test } from "vitest";

import { example, exampleKmip, misfitsOfKmip, oasis } from "#test";

import {
  kmipAt,
  kmipAttributes,
  kmipForm,
  type KmipItem,
  kmipJson,
  kmipSecrets,
  kmipText,
  type KmipValues,
} from "./kmip";

const kmip = example("describeKmip");

/** What is inside of a message of OASIS, at some tags. */
const inside = (item: KmipItem | undefined, ...tags: string[]): KmipItem[] => {
  const [tag, ...rest] = tags;
  if (tag === undefined) return Array.isArray(item?.value) ? item.value : [];
  const children = Array.isArray(item?.value) ? item.value : [];
  return inside(
    children.find((child) => child.tag === tag),
    ...rest,
  );
};

/** With a date in the place of what the cases of OASIS write for one. */
const dated = (values: unknown) =>
  JSON.parse(
    JSON.stringify(values).replaceAll(/\$NOW(?:-3600)?/g, "2026-12-29T10:00:00Z"),
  ) as unknown;

const id = "$UNIQUE_IDENTIFIER_0";

test.each<[Parameters<typeof oasis>[0], number, string, KmipValues]>([
  [
    "SKLC-M-1-30",
    0,
    "Create",
    {
      Attributes: {
        CryptographicAlgorithm: "AES",
        CryptographicLength: 256,
        CryptographicUsageMask: ["Decrypt", "Encrypt"],
        Name: ["SKLC-M-1-30"],
      },
      ObjectType: "SymmetricKey",
    },
  ],
  ["SKLC-M-1-30", 4, "Destroy", { UniqueIdentifier: id }],
  [
    "CS-BC-M-1-30",
    0,
    "Create",
    {
      ObjectType: "SymmetricKey",
      Attributes: {
        CryptographicAlgorithm: "AES",
        CryptographicLength: 128,
        CryptographicUsageMask: ["Decrypt", "Encrypt"],
        Name: ["CS-BC-M-1-30"],
        CryptographicParameters: [{ BlockCipherMode: "ECB" }],
        ActivationDate: "$NOW-3600",
      },
    },
  ],
  [
    "CS-BC-M-1-30",
    2,
    "Encrypt",
    { UniqueIdentifier: id, Data: "01020304050607080910111213141516" },
  ],
  [
    "CS-BC-M-1-30",
    4,
    "Revoke",
    { UniqueIdentifier: id, RevocationReason: { RevocationReasonCode: "Unspecified" } },
  ],
  [
    "SASED-M-2-30",
    0,
    "Locate",
    { Attributes: { Name: ["SASED-M-2-30-name"], ObjectType: "SecretData" } },
  ],
  [
    "SASED-M-2-30",
    2,
    "Register",
    {
      ObjectType: "SecretData",
      SecretData: {
        SecretDataType: "Password",
        KeyBlock: { KeyFormatType: "Raw", KeyValue: { KeyMaterial: "2a".repeat(32) } },
      },
      Attributes: {
        GroupLink: [{ type: "NameReference", value: "SASED-M-2-30-group" }],
        Attribute: [1, 2, 3, 4].map((number) => ({
          AttributeName: `CustomAttribute${number}`,
          AttributeValue: `CustomValue${number}`,
          VendorIdentification: "x",
        })),
        Name: ["SASED-M-2-30-name"],
      },
    },
  ],
])(
  "%s, message %i: %s is what the contract takes, with the attributes of the case",
  (name, at, operation, values) => {
    expect(misfitsOfKmip(operation, dated(kmipJson(values)))).toEqual([]);
    const items = inside(oasis(name)[at], "BatchItem", "RequestPayload", "Attributes");
    const read = kmipAttributes(kmip, items);
    const mask = read.CryptographicUsageMask as string[] | undefined;
    expect({ ...read, ...(mask && { CryptographicUsageMask: mask.toSorted() }) }).toEqual(
      values.Attributes ?? {},
    );
  },
);

test("the attributes that a case of OASIS answers are read into plain values", () => {
  const answer = inside(oasis("SKLC-M-1-30")[3], "BatchItem", "ResponsePayload", "Attributes");
  expect(kmipAttributes(kmip, answer)).toEqual({
    State: "PreActive",
    CryptographicUsageMask: ["Decrypt", "Encrypt"],
    UniqueIdentifier: id,
    ObjectType: "SymmetricKey",
    CryptographicAlgorithm: "AES",
    CryptographicLength: 256,
    Digest: [
      {
        HashingAlgorithm: "SHA_256",
        DigestValue: "bc12861408b8ac72cdb3b2748ad342b7dc519bd109046a1b931fdaed73591f29",
        KeyFormatType: "Raw",
      },
    ],
    InitialDate: "$NOW",
    LastChangeDate: "$NOW",
  });
});

test("the attributes of the object of the contract", () => {
  expect(kmipAttributes(kmip, example("getObject").attributes)).toMatchObject({
    Name: ["invoices 2026"],
    CryptographicUsageMask: ["Sign"],
    PublicKeyLink: ["c4d81f07-3b6a-4e92-9f40-15a7be28d6c3"],
    Attribute: [{ AttributeName: "department", AttributeValue: "billing" }],
    SignCounter: 5120,
  });
});

test("every operation has an answer among the examples, and it is what the contract gives", () => {
  expect(kmip.operations.length).toBeGreaterThan(40);
  for (const { name } of kmip.operations)
    expect(misfitsOfKmip(name, exampleKmip(name), "answer"), name).toEqual([]);
});

test("a value goes in the JSON as the contract says", () => {
  expect(kmipJson(new Date("2026-12-28T10:00:00.250Z"))).toBe("2026-12-28T10:00:00Z");
  for (const same of [[], ["Sign", "Verify"], false, "a", { type: "DateTime", value: "x" }])
    expect(kmipJson(same)).toEqual(same);
  const values = { Attributes: { Name: ["a", "b"], Comment: undefined, SaltLength: 32 } };
  expect(JSON.stringify(kmipJson(values))).toBe(
    '{"Attributes":{"Name":["a","b"],"SaltLength":32}}',
  );
});

test("a number that JSON does not hold goes in hexadecimal, with its sign", () => {
  expect(kmipJson(2 ** 40)).toBe(2 ** 40);
  expect(kmipJson(5n)).toBe(5);
  expect(kmipJson(2 ** 52)).toBe("0x0010000000000000");
  // The examples of KMIP Profiles 3.0, 5.5.1: 2^60, and -2 where it is written so.
  expect(kmipJson({ UsageLimitsTotal: 2n ** 60n })).toEqual({
    UsageLimitsTotal: "0x1000000000000000",
  });
  expect(kmipJson(-(2n ** 63n))).toBe("0x8000000000000000");
  expect(kmipJson([2n ** 63n])).toEqual(["0x00000000000000008000000000000000"]);
});

test("a value is taken for one of the first type that can be it", () => {
  const formOf = (structure: string, tag: string, value: Parameters<typeof kmipForm>[2]) =>
    kmipForm(kmip, kmip.structures[structure]?.find((it) => it.tag === tag)?.values ?? [], value);
  // A key in its parts is of the structure that has them.
  expect(formOf("KeyValue", "KeyMaterial", { QString: "04ab", RecommendedCurve: "P_256" })).toEqual(
    {
      type: "Structure",
      of: "TransparentECPublicKey",
    },
  );
  expect(formOf("KeyValue", "KeyMaterial", "00ff")?.type).toBe("ByteString");
  expect(formOf("VendorAttribute", "AttributeValue", 7)?.type).toBe("Integer");
  expect(formOf("VendorAttribute", "AttributeValue", "7")?.type).toBe("TextString");
  const date = { type: "DateTime", value: "2026-12-28T10:00:00Z" };
  expect(formOf("VendorAttribute", "AttributeValue", date)?.type).toBe("DateTime");
});

test("what is inside of some values is found by its names, and nothing where there is none", () => {
  const values: KmipValues = { PublicKey: { KeyBlock: { KeyFormatType: "Raw" } }, Name: ["a"] };
  expect(kmipAt(values, "PublicKey", "KeyBlock", "KeyFormatType")).toBe("Raw");
  expect(kmipAt(values, "PublicKey", "KeyValue", "KeyMaterial")).toBeUndefined();
  expect(kmipAt(values, "Name", "0")).toBeUndefined();
});

test("what the description does not know is read all the same", () => {
  const items = [
    { tag: "0x540001", type: "Integer", value: 1 },
    { tag: "0x540002", value: [{ tag: "Name", type: "TextString", value: "a" }] },
    { tag: "0x540001", type: "Integer", value: 2 },
  ];
  expect(kmipAttributes(kmip, items)).toEqual({
    "0x540001": [1, 2],
    "0x540002": { Name: "a" },
  });
});

test("the tags that may have a secret are known", () => {
  const secrets = kmipSecrets(kmip);
  expect([...secrets]).toEqual(expect.arrayContaining(["KeyMaterial", "Data", "Seed", "D"]));
  expect(secrets.has("UniqueIdentifier")).toBe(false);
});

test("a value is written in a line", () => {
  const { attributes } = example("getObject");
  const { CryptographicUsageMask, Name, Attribute, SignCounter, Sensitive, Comment } =
    kmipAttributes(kmip, attributes);
  expect(
    [CryptographicUsageMask, Name, Attribute, SignCounter, Sensitive, Comment].map(kmipText),
  ).toEqual([
    "Sign",
    "invoices 2026",
    "VendorIdentification: example, AttributeName: department, AttributeValue: billing",
    "5120",
    "true",
    "",
  ]);
  expect(kmipText(["Sign", { type: "NameReference", value: "a" }])).toBe("Sign, a");
  expect(kmipText(new Date(0))).toBe("1970-01-01T00:00:00.000Z");
});
