import { readFileSync } from "node:fs";
import { join } from "node:path";

import { expect, test } from "vitest";

import { mark } from "../src/ui/Logo/mark.ts";

test("the icon of the window is the mark of the logo", () => {
  const icon = readFileSync(join(import.meta.dirname, "../src/app/icon.svg"), "utf8");
  expect(icon).toContain(`d="${mark.drawing}"`);
  expect(icon).toContain(`transform="${mark.turned}"`);
});
