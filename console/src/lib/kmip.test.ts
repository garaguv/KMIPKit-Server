import { expect, test } from "vitest";

import { example, exampleKmip, oasis, refusedKmip } from "#test";

import {
  kmipAttributes,
  kmipChild,
  type KmipItem,
  kmipPayload,
  kmipReply,
  kmipRequest,
  kmipSecrets,
  kmipText,
  type KmipValues,
} from "./kmip";

const kmip = example("describeKmip");

/** The message without what the page does not send: the header has the version alone. */
const bare = (message: KmipItem | undefined): KmipItem => ({
  tag: "RequestMessage",
  value: [
    {
      tag: "RequestHeader",
      value: [kmipChild(message, "RequestHeader", "ProtocolVersion") ?? { tag: "", value: "" }],
    },
    kmipChild(message, "BatchItem") ?? { tag: "", value: "" },
  ],
});

/** The attributes in alphabetical order: whatever theirs is, it is the same message. The rest has an order. */
const sorted = (item: KmipItem): KmipItem => {
  if (!Array.isArray(item.value)) return item;
  const value = item.value.map(sorted);
  const byTag = (one: KmipItem, other: KmipItem) => (one.tag < other.tag ? -1 : 1);
  return { ...item, value: item.tag === "Attributes" ? value.toSorted(byTag) : value };
};

const id = "$UNIQUE_IDENTIFIER_0";

test.each<[Parameters<typeof oasis>[0], number, string, KmipValues]>([
  [
    "SKLC-M-1-30",
    0,
    "Create",
    {
      // The order is that of KMIP, whatever it is here.
      Attributes: {
        CryptographicAlgorithm: "AES",
        CryptographicLength: 256,
        CryptographicUsageMask: ["Encrypt", "Decrypt"],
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
    { Attributes: { Name: "SASED-M-2-30-name", ObjectType: "SecretData" } },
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
        GroupLink: { type: "NameReference", value: "SASED-M-2-30-group" },
        Attribute: [1, 2, 3, 4].map((number) => ({
          AttributeName: `CustomAttribute${number}`,
          AttributeValue: `CustomValue${number}`,
          VendorIdentification: "x",
        })),
        Name: "SASED-M-2-30-name",
      },
    },
  ],
])("%s, message %i: %s is written from plain values", (name, at, operation, values) => {
  expect(sorted(kmipRequest(kmip, operation, values))).toEqual(sorted(bare(oasis(name)[at])));
});

test("what the cases of OASIS answer is read into plain values", () => {
  const read = (name: Parameters<typeof oasis>[0], at: number, operation: string) => {
    const reply = kmipReply(oasis(name)[at] ?? { tag: "", value: "" });
    expect(reply).toMatchObject({ status: "Success", reason: undefined, message: undefined });
    return kmipPayload(kmip, operation, reply?.payload ?? []);
  };
  expect(read("SKLC-M-1-30", 1, "Create")).toEqual({
    ObjectType: "SymmetricKey",
    UniqueIdentifier: id,
  });
  expect(read("SKLC-M-1-30", 3, "GetAttributes")).toEqual({
    UniqueIdentifier: id,
    Attributes: {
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
    },
  });
  // Nothing was found: the payload is empty.
  expect(read("SASED-M-2-30", 1, "Locate")).toEqual({});
});

test("what is read is written again as it was", () => {
  const requests = (["SKLC-M-1-30", "CS-BC-M-1-30", "SASED-M-2-30"] as const)
    .flatMap(oasis)
    .filter(({ tag }) => tag === "RequestMessage");
  expect(requests).toHaveLength(9);
  // The fields of a request, read as if they were those of an answer.
  const both = {
    ...kmip,
    operations: kmip.operations.map((it) => ({ ...it, response: it.request })),
  };
  for (const message of requests) {
    const operation = kmipChild(message, "BatchItem", "Operation")?.value as string;
    const payload = kmipChild(message, "BatchItem", "RequestPayload")?.value as KmipItem[];
    const values = kmipPayload(both, operation, payload);
    expect(sorted(kmipRequest(kmip, operation, values))).toEqual(sorted(bare(message)));
  }
});

test("the examples of the contract: a Create, a Get that is refused, and the attributes of an object", () => {
  expect(kmipReply(example("sendKmip"))?.payload).toHaveLength(2);

  expect(kmipReply(refusedKmip())).toEqual({
    status: "OperationFailed",
    reason: "PermissionDenied",
    message: "the console gives no secret that is not wrapped: console.kmip_secret_material",
    payload: [],
  });
  expect(kmipReply({ tag: "ResponseMessage", value: [] })).toBeUndefined();

  expect(kmipAttributes(kmip, example("getObject").attributes)).toMatchObject({
    Name: ["invoices 2026"],
    CryptographicUsageMask: ["Sign"],
    PublicKeyLink: ["c4d81f07-3b6a-4e92-9f40-15a7be28d6c3"],
    Attribute: [{ AttributeName: "department", AttributeValue: "billing" }],
    SignCounter: 5120,
  });
});

test("every answer of the examples is read, and written again it is the same", () => {
  expect(kmip.operations.length).toBeGreaterThan(40);
  for (const { name, response } of kmip.operations) {
    const payload = kmipReply(exampleKmip(name))?.payload ?? [];
    // The answer, written as if it were a request.
    const both = { ...kmip, operations: [{ name, request: response, response }] };
    const written = kmipRequest(both, name, kmipPayload(kmip, name, payload));
    expect(
      sorted({ ...kmipChild(written, "BatchItem", "RequestPayload"), tag: name } as KmipItem),
    ).toEqual(sorted({ tag: name, value: payload }));
  }
});

test("each value goes with its type", () => {
  const attribute = (tag: string, value: KmipValues[string]) => {
    const message = kmipRequest(kmip, "Create", {
      ObjectType: "SymmetricKey",
      Attributes: { [tag]: value },
    });
    const { value: attributes } =
      kmipChild(message, "BatchItem", "RequestPayload", "Attributes") ?? {};
    return (attributes as KmipItem[]).map(({ type, value: written }) => [type, written]);
  };
  expect(attribute("CryptographicUsageMask", [])).toEqual([["Integer", 0]]);
  expect(attribute("CryptographicUsageMask", "Sign|Verify")).toEqual([["Integer", "Sign|Verify"]]);
  expect(attribute("ActivationDate", new Date("2026-12-28T10:00:00.250Z"))).toEqual([
    ["DateTime", "2026-12-28T10:00:00Z"],
  ]);
  expect(attribute("Sensitive", false)).toEqual([["Boolean", false]]);
  expect(attribute("Name", ["a", "b"])).toEqual([
    ["TextString", "a"],
    ["TextString", "b"],
  ]);
  expect(attribute("Name", [])).toEqual([]);
  expect(attribute("Comment", undefined)).toEqual([]);
  // The type of a value of a vendor is that of what it is, or the one it says.
  const vendor = (AttributeValue: string | number | KmipValues) =>
    (
      attribute("Attribute", {
        VendorIdentification: "x",
        AttributeName: "y",
        AttributeValue,
      })[0]?.[1] as KmipItem[]
    )[2];
  expect(vendor(7)).toMatchObject({ type: "Integer", value: 7 });
  expect(vendor({ type: "DateTime", value: "2026-12-28T10:00:00Z" })).toMatchObject({
    type: "DateTime",
    value: "2026-12-28T10:00:00Z",
  });
});

test("a number that JSON does not hold goes in hexadecimal, with its sign", () => {
  const total = (UsageLimitsTotal: number | bigint) => {
    const message = kmipRequest(kmip, "Create", {
      ObjectType: "SymmetricKey",
      Attributes: { UsageLimits: { UsageLimitsTotal, UsageLimitsUnit: "Byte" } },
    });
    return kmipChild(
      message,
      "BatchItem",
      "RequestPayload",
      "Attributes",
      "UsageLimits",
      "UsageLimitsTotal",
    )?.value;
  };
  expect(total(2 ** 40)).toBe(2 ** 40);
  expect(total(5n)).toBe(5);
  // The examples of KMIP Profiles 3.0, 5.5.1: 2^60, and -2 where it is written so.
  expect(total(2n ** 60n)).toBe("0x1000000000000000");
  expect(total(-(2n ** 63n))).toBe("0x8000000000000000");
  expect(total(2n ** 63n)).toBe("0x00000000000000008000000000000000");
});

test("a key in its parts is of the structure that has them", () => {
  const material = (KeyMaterial: KmipValues) => {
    const message = kmipRequest(kmip, "Register", {
      ObjectType: "PublicKey",
      Attributes: {},
      PublicKey: {
        KeyBlock: { KeyFormatType: "TransparentECPublicKey", KeyValue: { KeyMaterial } },
      },
    });
    return kmipChild(message, "BatchItem", "RequestPayload", "PublicKey", "KeyBlock", "KeyValue");
  };
  expect(material({ QString: "04ab", RecommendedCurve: "P_256" })?.value).toEqual([
    {
      tag: "KeyMaterial",
      value: [
        { tag: "RecommendedCurve", type: "Enumeration", value: "P_256" },
        { tag: "QString", type: "ByteString", value: "04ab" },
      ],
    },
  ]);
});

test("the header is that of each version", () => {
  const header = (version: string) =>
    kmipChild(kmipRequest({ ...kmip, version }, "Destroy", {}), "RequestHeader")?.value;
  // KMIP 2.1, 9.5: Batch Count is required. KMIP 3.0 has none.
  expect(header("2.1")).toHaveLength(2);
  expect(header("2.1")).toContainEqual({ tag: "BatchCount", type: "Integer", value: 1 });
  expect(header("3.0")).toHaveLength(1);
});

test("what KMIP has not is an error of who writes the page, and is not sent", () => {
  const create = (Attributes: KmipValues) => () =>
    kmipRequest(kmip, "Create", { ObjectType: "SymmetricKey", Attributes });
  expect(create({ Colour: "red" })).toThrow("Attributes has no Colour in KMIP 3.0.");
  expect(create({ Sensitive: 3 })).toThrow("Sensitive cannot have this value.");
  expect(() => kmipRequest(kmip, "Paint", {})).toThrow("does not have Paint in KMIP 3.0.");
});

test("what the description does not know is read all the same", () => {
  const items = [
    { tag: "0x540001", type: "Integer", value: 1 },
    { tag: "0x540002", value: [{ tag: "Name", type: "TextString", value: "a" }] },
    { tag: "0x540001", type: "Integer", value: 2 },
  ];
  expect(kmipPayload(kmip, "Create", items)).toEqual({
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

test("a structure that has to be there is there with nothing in it, and an object nobody gave is not", () => {
  const payload = (operation: string, values: KmipValues) =>
    kmipChild(kmipRequest(kmip, operation, values), "BatchItem", "RequestPayload")?.value;
  expect(payload("Locate", {})).toEqual([{ tag: "Attributes", value: [] }]);
  expect(payload("Register", { ObjectType: "OpaqueObject" })).toEqual([
    { tag: "ObjectType", type: "Enumeration", value: "OpaqueObject" },
    { tag: "Attributes", value: [] },
  ]);
});

test("a date that is there twice is from one to the other, and a mask is one value", () => {
  const Attributes = {
    InitialDate: ["2026-12-01T00:00:00Z", "2026-12-28T00:00:00Z"],
    CryptographicUsageMask: ["Encrypt", "Decrypt"],
  };
  const message = kmipRequest(kmip, "Locate", { Attributes });
  expect(kmipChild(message, "BatchItem", "RequestPayload", "Attributes")?.value).toEqual([
    { tag: "CryptographicUsageMask", type: "Integer", value: "Encrypt|Decrypt" },
    { tag: "InitialDate", type: "DateTime", value: "2026-12-01T00:00:00Z" },
    { tag: "InitialDate", type: "DateTime", value: "2026-12-28T00:00:00Z" },
  ]);
});
