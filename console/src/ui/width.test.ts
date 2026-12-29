import { expect, test } from "vitest";

const sheets = import.meta.glob<string>("./*/*.module.css", {
  query: "?raw",
  import: "default",
  eager: true,
});

// What is as wide as what it says. A Stack, a Card, a Section, a Form and a page put one thing under another
// and make each as wide as they are: right for a table, and a button would be a bar. jsdom measures nothing,
// so this reads the rule that prevents it.
test.each([
  ["Badge", "badge"],
  ["Button", "button"],
  ["Code", "inline"],
  ["IconButton", "button"],
  ["Identifier", "identifier"],
  ["KeyMark", "mark"],
  ["Link", "link"],
  ["Menu", "around"],
  ["Moment", "moment"],
  ["Secret", "secret"],
  ["Spinner", "spinner"],
  ["StatusBadge", "badge"],
  ["Tooltip", "around"],
])("%s is not stretched by what it is in", (component, name) => {
  const sheet = sheets[`./${component}/${component}.module.css`] ?? "";
  const rules = Array.from(sheet.matchAll(/([^{}]+)\{([^}]*)\}/g))
    .filter(([, selectors = ""]) => selectors.split(",").some((it) => it.trim() === `.${name}`))
    .map(([, , declarations = ""]) => declarations)
    .join("");
  expect(rules).toMatch(/(?<!-)inline-size: /);
});
