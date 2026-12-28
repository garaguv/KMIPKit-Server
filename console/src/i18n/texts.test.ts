import { expect, test } from "vitest";

import type { Texts } from "./catalogue";

const english = import.meta.glob<Texts>("../**/texts.en.ts", { eager: true, import: "en" });
const files = import.meta.glob<string>("../**/*.{ts,tsx}", {
  eager: true,
  query: "?raw",
  import: "default",
});

/** The texts of a catalogue by their path: `sessionEnds.idle`. */
const paths = (texts: Texts, before = ""): string[] =>
  Object.entries(texts).flatMap(([name, text]) =>
    typeof text === "object" ? paths(text, `${before}${name}.`) : [before + name],
  );

/** Whether some code reads it from `t`: by its path, or a group that it is in, whole (`t.states[tone]`). */
function used(path: string, code: string): boolean {
  const names = path.split(".");
  return names.some((_, at) => {
    const group = names.slice(0, at + 1).join("\\.");
    const whole = at === names.length - 1 ? "\\b" : "\\b(?!\\s*\\.)";
    return new RegExp(`\\bt\\s*\\.${group}${whole}`).test(code);
  });
}

test("a text is found by its path, and by its group", () => {
  expect(used("a.b", "t.a.b(1)")).toBe(true);
  expect(used("a.b", "t.a[name]")).toBe(true);
  expect(used("a.b", "t.a.c")).toBe(false);
  expect(used("a.b", "t.a.bc")).toBe(false);
});

// That a language has the same as English is said by the types; this says what is left over.
test.each(Object.entries(english))("something uses every text of %s", (file, texts) => {
  const folder = file.replace("texts.en.ts", "");
  const code = Object.entries(files)
    .filter(
      ([name]) => name.startsWith(folder) && !/\.(test|gallery)\.tsx$|\/texts\.\w+/.test(name),
    )
    .map(([, text]) => text)
    .join("\n");
  expect(paths(texts).filter((path) => !used(path, code))).toEqual([]);
});
