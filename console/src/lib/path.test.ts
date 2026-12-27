import { expect, test } from "vitest";

import { isConsolePath, isHost } from "./path";

test("a path stays in the console, and an address does not", () => {
  for (const good of ["/", "/objects/12?state=Active#links", "/audit//x"]) {
    expect(isConsolePath(good), good).toBe(true);
  }
  for (const bad of [
    "",
    "objects",
    "//example.com/x",
    "/\\example.com",
    "/\t/example.com",
    "https://example.com",
    "javascript" + ":alert(1)",
  ]) {
    expect(isConsolePath(bad), bad).toBe(false);
  }
});

test("a host is one for the browser", () => {
  for (const good of ["192.0.2.7", "[2001:db8::7]", "db.example.com"]) {
    expect(isHost(good), good).toBe(true);
  }
  for (const bad of ["300.1.1.1", "[::zz]", "a b", ""]) expect(isHost(bad), bad).toBe(false);
});
