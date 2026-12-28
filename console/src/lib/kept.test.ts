import { beforeEach, expect, test, vi } from "vitest";

import { kept } from "./kept";

const values = ["system", "light", "dark"] as const;
const apply = vi.fn();
const theme = () => kept("theme", values, "system", apply);

beforeEach(() => {
  localStorage.clear();
  apply.mockClear();
});

test("what is chosen is put on the page, told and kept", () => {
  const first = theme();
  expect(first.now()).toBe("system");
  const listener = vi.fn();
  const stop = first.subscribe(listener);
  first.choose("dark");
  expect(apply.mock.calls).toEqual([["system"], ["dark"]]);
  expect(listener).toHaveBeenCalledOnce();
  stop();
  first.choose("light");
  expect(listener).toHaveBeenCalledOnce();
  expect(theme().now()).toBe("light");
});

test("what was kept and is not one of the values is not used", () => {
  localStorage.setItem("theme", "red");
  expect(theme().now()).toBe("system");
});

test("in a browser that keeps nothing it is chosen all the same", () => {
  vi.spyOn(Storage.prototype, "getItem").mockImplementation(() => {
    throw new Error("denied");
  });
  vi.spyOn(Storage.prototype, "setItem").mockImplementation(() => {
    throw new Error("denied");
  });
  const choice = theme();
  choice.choose("dark");
  expect(choice.now()).toBe("dark");
});
