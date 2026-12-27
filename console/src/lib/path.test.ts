import { expect, test } from "vitest";

import { isConsolePath } from "./path";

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
