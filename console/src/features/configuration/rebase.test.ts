import { expect, test } from "vitest";

import { example } from "#test";

import { rebase } from "./rebase";
import type { Block } from "./tree";

const { settings } = example("describeConfiguration");
const secret = (from: string) => ({ secret: "set", from });
const on = (was: Block, mine: Block, now: Block) => rebase(settings, was, mine, now);

test("what only one side changed is kept, and what both did is that of the file, and is said", () => {
  const was = { limits: { max_depth: 32, max_connections: 256, max_batch_items: 64 } };
  const { tree, lost } = on(
    was,
    { limits: { ...was.limits, max_depth: 8, max_connections: 1 }, hash: { md5: true } },
    { limits: { ...was.limits, max_connections: 2, max_batch_items: 3 }, log_level: "warn" },
  );
  expect(tree).toEqual({
    limits: { max_depth: 8, max_connections: 2, max_batch_items: 3 },
    hash: { md5: true },
    log_level: "warn",
  });
  expect(lost).toEqual(["limits.max_connections"]);
});

test("the same change in both sides is no loss", () => {
  const { tree, lost } = on({ log_level: "info" }, { log_level: "warn" }, { log_level: "warn" });
  expect(tree).toEqual({ log_level: "warn" });
  expect(lost).toEqual([]);
});

test("the clients are told apart by their name, wherever each is now", () => {
  const app = { name: "app", operations: ["Get"] };
  const old = { name: "old", operations: ["Get"] };
  const backup = { name: "backup", operations: ["Query"] };
  const { tree, lost } = on(
    { clients: [app, old] },
    { clients: [{ ...app, operations: ["Get", "Locate"] }, { name: "new" }] },
    { clients: [backup, app, old] },
  );
  expect(tree).toEqual({
    clients: [backup, { ...app, operations: ["Get", "Locate"] }, { name: "new" }],
  });
  expect(lost).toEqual([]);
});

test("one that was taken out here and changed there is there, and the other way round it is not", () => {
  const app = { name: "app", operations: ["Get"] };
  const here = on({ clients: [app] }, { clients: [] }, { clients: [{ ...app, operations: [] }] });
  expect(here).toEqual({
    tree: { clients: [{ ...app, operations: [] }] },
    lost: ["clients[0]"],
  });
  const there = on({ clients: [app] }, { clients: [{ ...app, operations: [] }] }, { clients: [] });
  expect(there).toEqual({ tree: { clients: [] }, lost: ["clients (app)"] });
});

test("a secret is that of the new reading, and never one of another place", () => {
  const user = (at: string) => ({ name: "ana", password_hash: secret(`${at}.password_hash`) });
  const reports = (at: number) => ({ name: "reports", users: [user(`clients[${at}].users[0]`)] });
  const { tree, lost } = on(
    { clients: [reports(0)] },
    // Its operations changed, and the same client with another name is another one.
    {
      clients: [
        { ...reports(0), operations: ["Get"] },
        { ...reports(0), name: "copy" },
      ],
    },
    { clients: [{ name: "first" }, reports(1)] },
  );
  expect(tree).toEqual({
    clients: [
      { name: "first" },
      { ...reports(1), operations: ["Get"] },
      { name: "copy", users: [{ name: "ana", password_hash: undefined }] },
    ],
  });
  expect(lost).toEqual([]);
});

test("a password that was given here stays, though its place is another", () => {
  const user = (hash: Block | string) => ({ name: "ana", password_hash: hash });
  const { tree, lost } = on(
    { clients: [{ name: "reports", users: [user(secret("clients[0].users[0].password_hash"))] }] },
    { clients: [{ name: "reports", users: [user("$pbkdf2-sha256$new")] }] },
    {
      clients: [
        { name: "first" },
        { name: "reports", users: [user(secret("clients[1].users[0].password_hash"))] },
      ],
    },
  );
  expect(tree).toEqual({
    clients: [{ name: "first" }, { name: "reports", users: [user("$pbkdf2-sha256$new")] }],
  });
  expect(lost).toEqual([]);
});

test("what has no name yet is not lost, and a list with no names is one whole", () => {
  const blank = { operations: ["Get"] };
  const { tree } = on({ clients: [] }, { clients: [blank, blank] }, { clients: [{ name: "app" }] });
  expect(tree).toEqual({ clients: [{ name: "app" }, blank, blank] });
  const denied = (sha: string) => [{ certificate_sha256: sha }];
  expect(
    on(
      { denied_certificates: denied("a") },
      { denied_certificates: denied("b") },
      { denied_certificates: denied("c") },
    ),
  ).toEqual({ tree: { denied_certificates: denied("c") }, lost: ["denied_certificates"] });
});
