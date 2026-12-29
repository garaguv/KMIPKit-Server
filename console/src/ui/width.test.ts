import { expect, test } from "vitest";

const sheets = import.meta.glob<string>("./*/*.module.css", {
  query: "?raw",
  import: "default",
  eager: true,
});

/** What a style sheet says of a selector, in all its rules. */
function rulesOf(component: string, selector: string): string {
  const sheet = (sheets[`./${component}/${component}.module.css`] ?? "").replace(
    /\/\*[\s\S]*?\*\//g,
    "",
  );
  return Array.from(sheet.matchAll(/([^{}]+)\{([^{}]*)\}/g))
    .filter(([, selectors = ""]) => selectors.split(",").some((it) => it.trim() === selector))
    .map(([, , declarations = ""]) => declarations)
    .join("");
}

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
  expect(rulesOf(component, `.${name}`)).toMatch(/(?<!-)inline-size: /);
});

test("no column of a table is so narrow that a word is broken: in a phone the table scrolls", () => {
  expect(rulesOf("Table", ".table .cell :not(code)")).toContain("overflow-wrap: break-word");
  expect(rulesOf("Table", ".cell:has(code)")).toContain("min-inline-size: var(--size-cell)");
  expect(rulesOf("Table", ".table")).toContain("inline-size: max-content");
  // With its mark it would be wider than the widest column, and go over the next one.
  expect(rulesOf("Identifier", "td .identifier")).toContain("max-inline-size: var(--size-cell)");
});

test("a table has no scroll of its own but sideways, so that its titles stay with the page", () => {
  expect(rulesOf("Table", ".frame")).toContain("overflow: clip");
  expect(rulesOf("Table", ".frame")).not.toContain("max-block-size");
  expect(rulesOf("Table", ".sideways")).toContain("overflow: auto hidden");
  expect(rulesOf("Table", ".head")).toContain("inset-block-start: var(--size-stuck)");
});

test("cards with bars or a chart are as high as what they have", () => {
  expect(rulesOf("Grid", ".large")).toContain("align-items: start");
});

test("a control beside one with a longer hint is not stretched", () => {
  expect(rulesOf("Field", ".field")).toContain("align-content: start");
});

test("the plate and the card where one signs in are as wide and as high as each other", () => {
  const pair = rulesOf("PlainPage", ".withPlate");
  expect(pair).toContain("grid-template-columns: minmax(0, 1fr) minmax(0, 1fr)");
  // Each is stretched to the higher of the two.
  expect(pair + rulesOf("PlainPage", ".pair")).not.toMatch(/align-items|place-items/);
  expect(rulesOf("PlainPage", ".withPlate > *")).toContain("min-block-size: ");
});
