import { expect, test } from "vitest";

import { example } from "#test";

import { groupOf, has } from "./groups";

const none = new Set<string>();

test.each([
  ["identity", ["UniqueIdentifier", "Name", "ObjectType", "CertificateSubjectCN"]],
  ["cryptography", ["CryptographicUsageMask", "CryptographicLength", "KeyFormatType", "Digest"]],
  ["life", ["State", "ProtectStopDate", "ProcessStartDate", "RotateName", "RevocationReason"]],
  ["protection", ["Sensitive", "ProtectionLevel", "ProtectionStorageMask", "KeyValuePresent"]],
  ["counters", ["SignCounter", "UsageLimits"]],
  ["rest", ["Attribute", "PublicKeyLink", "OneThatKmipAdds"]],
])("what is about %s", (group, tags) => {
  expect(tags.map(groupOf)).toEqual(tags.map(() => group));
});

test("of what the server describes, only the links and what a vendor adds are of no group", () => {
  const rest = example("describeKmip")
    .attributes.map(({ tag }) => tag)
    .filter((tag) => groupOf(tag) === "rest" && !tag.endsWith("Link"));
  expect(rest).toEqual(["Attribute"]);
});

test("an attribute is found by its name, however it is written, and by its value, inside too", () => {
  const mask = { tag: "CryptographicUsageMask", type: "Integer", value: "Sign|Verify" };
  const vendor = { tag: "Attribute", value: [{ tag: "AttributeValue", value: "billing" }] };
  expect(["usage mask", "USAGEMASK", "verify", ""].every((it) => has(mask, it, none))).toBe(true);
  expect(has(mask, "encrypt", none)).toBe(false);
  expect(has(vendor, "billing", none)).toBe(true);
});

test("a secret is not found by what it is", () => {
  const item = { tag: "CryptographicParameters", value: [{ tag: "Random", value: "C0FFEE" }] };
  expect(has(item, "C0F", new Set(["Random"]))).toBe(false);
  expect(has(item, "random", new Set(["Random"]))).toBe(true);
});
