import { expect, test } from "vitest";

import { hasWords } from "./bare";

test("what is looked for is found without its accents nor its capitals, and in any order", () => {
  expect(hasWords("Cuánto dura una sesión", "SESION cuanto")).toBe(true);
  expect(hasWords("Cuánto dura una sesión", "sesion nada")).toBe(false);
  expect(hasWords("Anything", "  ")).toBe(true);
});
