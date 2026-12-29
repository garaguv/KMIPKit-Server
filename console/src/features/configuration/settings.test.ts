import { expect, test } from "vitest";

import type { Schemas } from "#api";
import { example } from "#test";

import {
  beside,
  changesOf,
  everySetting,
  pathOf,
  placesOf,
  setHere,
  type Setting,
  settledOf,
  type Whole,
  writtenOf,
} from "./settings";
import { type Block, fileOf, isIn, same, valueAt } from "./tree";

const { settings } = example("describeConfiguration");
const { configuration: tree } = example("getConfiguration");
const whole: Whole = { settings, tree };
const settingsOfPlugin = settings
  .flatMap((it) => (it.kind === "block" ? it.settings : []))
  .find((it): it is Extract<Setting, { kind: "cases" }> => it.kind === "cases");

test("what there is at a path, and what is inside of a place", () => {
  expect(valueAt(tree, "clients[2].users[0].name")).toBe("ana");
  expect(valueAt(tree, "clients[9].name")).toBeUndefined();
  expect(valueAt(tree, "limits.constructor")).toBeUndefined();
  expect(isIn("clients[1].name", "clients")).toBe(true);
  expect(isIn("clients[10]", "clients[1]")).toBe(false);
});

test("two that say the same are the same in any order, and one with nothing written is one that is not there", () => {
  expect(same({ a: 1, b: [{ c: 2 }] }, { b: [{ c: 2 }], a: 1, d: undefined })).toBe(true);
  expect(same({ a: 1 }, { a: 1, b: 2 })).toBe(false);
  expect(same(["a", "b"], ["b", "a"])).toBe(false);
  expect(same([], {})).toBe(false);
});

test("the file is what the server runs with, and in its place what waits for a restart", () => {
  const file = fileOf({
    configuration: { limits: { max_depth: 8, max_connections: 256 }, hash: { md5: true } },
    waits_for_a_restart: [
      { path: "limits.max_connections", value: 512 },
      { path: "hash.md5" },
      { path: "random.max_bytes", value: 1 },
    ],
  });
  expect(
    same(file, {
      limits: { max_depth: 8, max_connections: 512 },
      hash: {},
      random: { max_bytes: 1 },
    }),
  ).toBe(true);
});

test("a case is the first one that holds, of the same item of a list", () => {
  expect(beside("clients[].users", "clients[3].console")).toBe("clients[3].users");
  const nameOfCase = (plugin: Block) =>
    settingsOfPlugin && settledOf(settingsOfPlugin, { settings, tree: { plugin } }, "plugin").id;
  expect(nameOfCase({ name: "software" })).toBe("plugin.settings(software)");
  expect(nameOfCase({ name: "software", process: {} })).toBe("plugin.settings(process)");
  expect(nameOfCase({ name: "kmip" })).toBe("plugin.settings(kmip)");
  expect(nameOfCase({ name: "acme" })).toBe("plugin.settings(other)");
});

test("a value that nobody wrote is its default for a case too", () => {
  const common = { required: false, takes_effect: "restart", page: "p", summary: "s" };
  const described = [
    { ...common, kind: "boolean", id: "fast", key: "fast", path: "fast", default: true },
    {
      ...common,
      kind: "cases",
      id: "how",
      key: "how",
      path: "how",
      cases: [
        {
          name: "fast",
          when: [{ path: "fast", is: "true" }],
          setting: { ...common, kind: "text", id: "how(fast)", key: "how", path: "how" },
        },
        {
          name: "other",
          when: [],
          setting: { ...common, kind: "text", id: "how(other)", key: "how", path: "how" },
        },
      ],
    },
  ] as unknown as Setting[];
  const ids = (of: Block) => placesOf({ settings: described, tree: of }).map((it) => it.setting.id);
  expect(ids({})).toEqual(["fast", "how(fast)"]);
  expect(ids({ fast: false })).toEqual(["fast", "how(other)"]);
});

test("the places are those of each block that there is, with what names it", () => {
  const places = placesOf(whole);
  const [name] = places.filter((it) => it.path === "clients[2].users[0].name");
  expect(name?.setting.id).toBe("clients[].users[].name");
  expect(name?.names).toEqual(["reports", "ana"]);
  // Of a list with nothing, where they would be.
  expect(places.some((it) => it.path === "clients[0].users[].name")).toBe(true);
});

test("an address asks for a place by its path, or by the id of the setting and what names each block", () => {
  expect(pathOf(whole, "clients[2].operations", [])).toBe("clients[2].operations");
  expect(pathOf(whole, "clients[2].operations[3]", [])).toBe("clients[2].operations[3]");
  expect(pathOf(whole, "clients[2]", [])).toBe("clients[2]");
  expect(pathOf(whole, "clients[].operations", ["reports"])).toBe("clients[2].operations");
  expect(pathOf(whole, "clients[]", ["reports"])).toBe("clients[2]");
  expect(pathOf(whole, "clients[].users[].name", ["reports", "ana"])).toBe(
    "clients[2].users[0].name",
  );
  // A `one_of` is at the one that is written.
  expect(pathOf(whole, "clients[](certificate)", ["app"])).toBe("clients[1].issuer_and_subject_of");
  // Of a setting with two paths alike, that of the plugin there is.
  expect(pathOf(whole, "plugin.settings.seal_with", [])).toBe("plugin.settings.seal_with");
  expect(pathOf(whole, "plugin.settings(software).seal_with", [])).toBe(
    "plugin.settings.seal_with",
  );
  // Of the blocks of a list, and of none in particular.
  expect(pathOf(whole, "clients[].operations", [])).toBe("clients");
  // There is only one, and it has no name.
  expect(pathOf(whole, "denied_certificates[]", [])).toBe("denied_certificates[0]");
});

test("a place that is not there is not another", () => {
  expect(pathOf(whole, "clients[9].name", [])).toBeUndefined();
  expect(pathOf(whole, "clients[].operations", ["nobody"])).toBeUndefined();
  expect(pathOf(whole, "clients[].users[].name", ["reports", "vera"])).toBeUndefined();
  expect(pathOf(whole, "plugin.settings(kmip).host", [])).toBeUndefined();
  expect(pathOf(whole, "nothing", [])).toBeUndefined();
  expect(pathOf(whole, "", [])).toBeUndefined();
});

test("what nobody wrote does not go to the server, and a block that turns something on does", () => {
  const sent = writtenOf({
    settings,
    tree: {
      limits: { max_depth: undefined },
      hash: {},
      metrics: { address: undefined },
      clients: [{ name: "app", users: undefined, kmip_users: { groups: undefined } }],
      // Nobody describes it, and it stays.
      new_block: { secret: "set", from: "new_block" },
    },
  });
  expect(sent).toEqual({
    hash: {},
    metrics: {},
    clients: [{ name: "app", kmip_users: {} }],
    new_block: { secret: "set", from: "new_block" },
  });
});

test("the whole example goes to the server as it came", () => {
  expect(writtenOf(whole)).toEqual(tree);
});

test("every setting is found, whatever it is inside of", () => {
  const all = JSON.stringify(settings).match(/"id":/g) ?? [];
  expect(everySetting(settings)).toHaveLength(all.length);
  expect(new Set(everySetting(settings).map(({ id }) => id)).size).toBe(all.length);
  const kinds: Schemas["Setting"]["kind"][] = ["cases", "one_of", "free", "secret"];
  for (const kind of kinds)
    expect(everySetting(settings).some((it) => it.kind === kind)).toBe(true);
});

/** The example with something changed in it. */
function changed(change: (tree: Record<string, Block>) => void): Block {
  const copy = structuredClone(tree) as Record<string, Block>;
  change(copy);
  return copy;
}
const changesIn = (after: Block) =>
  changesOf({ settings, tree: after }, tree).map(({ path, names, before, after: now }) => ({
    path,
    names,
    before,
    now,
  }));

test("what changed is said one by one, inside of a block of a list too", () => {
  expect(changesIn(tree)).toEqual([]);
  const after = changed(({ limits, clients }) => {
    if (limits !== undefined) limits.max_depth = 8;
    const reports = (clients as unknown as Block[])[2];
    if (reports !== undefined) reports.console = "look";
  });
  expect(changesIn(after)).toEqual([
    { path: "limits.max_depth", names: [], before: 32, now: 8 },
    { path: "clients[2].console", names: ["reports"], before: undefined, now: "look" },
  ]);
});

test("a list with other blocks, and what is turned off, are one change", () => {
  const after = changed((all) => {
    (all.clients as unknown as Block[]).shift();
    delete all.metrics;
    // Nobody describes it.
    delete all.log_level;
    (all as Block).forgotten = "x";
  });
  expect(changesIn(after).map(({ path }) => path)).toEqual([
    "clients",
    "metrics",
    "log_level",
    "forgotten",
  ]);
});

test("a block with nothing written is as one that is not there, unless it turns something on", () => {
  const paths = (before: Block, after: Block) =>
    changesOf({ settings, tree: after }, before).map(({ path }) => path);
  expect(paths({}, { limits: { max_depth: undefined } })).toEqual([]);
  expect(paths({}, { metrics: {} })).toEqual(["metrics"]);
  expect(paths({ limits: { max_depth: 8 } }, {})).toEqual(["limits.max_depth"]);
});

test("what somebody set is what is not at its default, or has none", () => {
  const paths = setHere(whole).map(({ path }) => path);
  // `limits.max_connections` is 256, which is what it would be.
  expect(paths).not.toContain("limits.max_connections");
  expect(paths).toContain("listen.address");
  expect(paths).toContain("clients");
  expect(paths.filter((it) => it.startsWith("clients"))).toEqual(["clients"]);
  expect(paths).toContain("console.allow_changes");
});
