import { expect, test } from "vitest";

import { example } from "#test";

import { type Group, inGroups, opensSomething } from "./groups";

/** The operations that a client may be given, as the server describes them. */
function every(): string[] {
  const text = JSON.stringify(example("describeConfiguration"));
  const [, choices = "[]"] =
    /"id":"clients\[\]\.operations\[\]".*?"choices":(\[.*?\])/.exec(text) ?? [];
  return (JSON.parse(choices) as { value: string }[]).map(({ value }) => value);
}

const of = (group: Group, operations: string[]) =>
  inGroups(operations).find((it) => it.group === group)?.operations;

test("every operation that a client may be given is in one group, and once", () => {
  const all = every();
  expect(all.length).toBeGreaterThan(60);
  expect(
    inGroups(all)
      .flatMap(({ operations }) => operations)
      .sort(),
  ).toEqual([...all].sort());
  expect(of("other", all)).toEqual(["Notify", "Put", "PKCS_11"]);
});

test("a group with none is there, and what is not known is not lost", () => {
  expect(of("destroy", ["Get", "Teleport"])).toEqual([]);
  expect(of("take", ["Get", "Teleport"])).toEqual(["Get"]);
  expect(of("other", ["Get", "Teleport"])).toEqual(["Teleport"]);
});

test("a permission for keys that are not active opens something only with what decrypts or verifies", () => {
  expect(opensSomething(["Encrypt", "Sign", "MAC", "Get"])).toBe(false);
  for (const name of ["Decrypt", "SignatureVerify", "MACVerify"]) {
    expect(opensSomething([name])).toBe(true);
  }
});
