import { expect, test } from "vitest";

import { render, screen } from "#test";

import { named } from "../StatusBadge/named";
import { cutsOf, drawingOf, materialOf } from "./blade";
import { KeyMark } from "./KeyMark";

// These do not change: whoever uses the console knows a key by its blade.
test.each<[string, number[], number]>([
  ["7f1c7f0e-2f0e-4b53-9d1c-1d5a0c3e8a11", [3, 4, 3, 2, 1, 3], 0],
  ["1", [1, 4, 2, 0, 0, 0], 2],
  ["payroll/2026 ñ", [1, 1, 0, 4, 3, 3], 1],
])("the blade of an identifier is for ever: %s", (identifier, cuts, bow) => {
  expect(cutsOf(identifier)).toEqual({ cuts, bow });
});

test("two that differ in a letter are cut in another way, and few of many are the same", () => {
  const blades = Array.from({ length: 1000 }, (_, at) => JSON.stringify(cutsOf(`key-${at}`)));
  expect(blades[1]).not.toBe(blades[2]);
  expect(new Set(blades).size).toBeGreaterThan(960);
});

test("every state that has a name has its metal, and another has none", () => {
  expect(Object.keys(named.state).map(materialOf)).not.toContain("unknown");
  expect(materialOf("Lost")).toBe("unknown");
  expect(materialOf()).toBe("unknown");
});

test("the state changes the metal and not the cuts, and only what is compromised is broken", () => {
  const path = (state?: string) => {
    const { container, unmount } = render(<KeyMark identifier="7" state={state} />);
    const drawn = container.querySelector("path")?.getAttribute("d");
    unmount();
    return drawn;
  };
  expect(path("Active")).toBe(drawingOf("7"));
  expect(path("Destroyed")).toBe(path("Active"));
  expect(path()).toBe(path("Active"));
  expect(path("Compromised")).not.toBe(path("Active"));
  expect(path("Compromised")).not.toMatch(/NaN|undefined/);
});

test("a screen reader says nothing of it", () => {
  render(<KeyMark identifier="7" state="Active" />);
  expect(screen.queryByRole("img")).toBeNull();
});
