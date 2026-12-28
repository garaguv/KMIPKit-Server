import { expect, test } from "vitest";

import { example } from "#test";

import { dangersOf } from "./dangers";
import type { Block } from "./tree";

const { settings } = example("describeConfiguration");
const { configuration } = example("getConfiguration");
const before = configuration as Block & { clients: Block[]; listen: Block; console: Block };

/** What a change of the example risks, for who is signed in as `operators`. */
const risks = (change: Block) =>
  dangersOf(settings, before, { ...before, ...change }, "operators").map(
    ({ risk, path }) => `${risk} ${path}`,
  );
const without = (block: Block, name: string): Block => ({ ...block, [name]: undefined });

test("a change that shuts nobody out has none", () => {
  expect(risks({})).toEqual([]);
  expect(risks({ limits: { max_connections: 1024 } })).toEqual([]);
  expect(risks({ clients: [...before.clients, { name: "new" }] })).toEqual([]);
});

test("a client that is taken out, and the one that is signed in", () => {
  expect(risks({ clients: before.clients.slice(1) })).toEqual(["gone clients[0]"]);
  expect(risks({ clients: before.clients.slice(0, 3) })).toEqual(["yourself clients[3]"]);
  const [backup = {}, app = {}, reports = {}, operators = {}] = before.clients;
  const others = [backup, app, reports];
  expect(risks({ clients: [...others, without(operators, "console")] })).toEqual([
    "yourself clients[3]",
  ]);
  // Another name is another client.
  expect(risks({ clients: [...others, { ...operators, name: "others" }] })).toContain(
    "yourself clients[3]",
  );
});

test("another certificate for a client", () => {
  const [backup = {}, ...rest] = before.clients;
  const another = { ...backup, certificate_sha256: "5f".repeat(32) };
  expect(risks({ clients: [another, ...rest] })).toEqual(["another clients[0]"]);
});

test("a certificate that is not denied any more, though it has no name", () => {
  expect(risks({ denied_certificates: [] })).toEqual(["gone denied_certificates[0]"]);
});

test("an authority, an address, and something that is turned off", () => {
  const listen = {
    ...without(before.listen, "https"),
    client_ca_file: "others.pem",
    address: "0.0.0.0:1",
  };
  expect(risks({ listen })).toEqual([
    "address listen.address",
    "file listen.client_ca_file",
    "off listen.https",
  ]);
  expect(risks({ console: undefined })).toEqual(["off console"]);
});

test("what the server warns of, unless it goes back to its default", () => {
  expect(risks({ console: { ...before.console, kmip_secret_material: true } })).toEqual([
    "warning console.kmip_secret_material",
  ]);
  expect(risks({ console: { ...before.console, kmip: false } })).toEqual([]);
});

test("another plugin is what the server warns of", () => {
  expect(risks({ plugin: { name: "kmip", settings: { host: "kms.example.com" } } })).toEqual([
    "warning plugin.name",
  ]);
});
