import { expect, test } from "vitest";

import { preferred } from "./language";

test("the page is in the first language of the browser that it has, and in English if it has none", () => {
  expect(preferred(["es-MX", "en"])).toBe("es");
  expect(preferred(["fr-FR", "ES", "en"])).toBe("es");
  expect(preferred(["en-GB", "es"])).toBe("en");
  expect(preferred(["fr", "de"])).toBe("en");
  expect(preferred([])).toBe("en");
});
