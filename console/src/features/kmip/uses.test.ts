import { expect, test } from "vitest";

import { example } from "#test";

import { isOfTheClient, offeredIn } from "./uses";

const description = example("describeKmip");
const tags = (operation: string) =>
  offeredIn(description, operation).attributes.map(({ tag }) => tag);

test("no form offers what only the server writes, but to look for it", () => {
  const ofTheServer = description.attributes.filter((it) => it.set_by === "server");
  expect(ofTheServer.length).toBeGreaterThan(0);
  const all = description.operations.map(({ name }) => name);
  for (const operation of all.filter((it) => it !== "Locate" && it !== "Import"))
    for (const { tag } of ofTheServer) expect(tags(operation), operation).not.toContain(tag);
  expect(tags("Locate")).toContain("State");
  expect(tags("AddAttribute")).not.toContain("CryptographicLength");
  expect(tags("Create")).toContain("CryptographicLength");
  expect(tags("ModifyAttribute")).not.toContain("CryptographicUsageMask");
});

test("a user, a group and a credential are of their client", () => {
  const types = description.enumerations.ObjectType ?? [];
  expect(types.filter(isOfTheClient)).toEqual([
    "User",
    "Group",
    "PasswordCredential",
    "DeviceCredential",
    "OneTimePasswordCredential",
    "HashedPasswordCredential",
  ]);
});
