// @vitest-environment node
import { expect, test } from "vitest";

import { missingClasses, problemsOf, tokensOf } from "./check-tokens.ts";

const defined = tokensOf(":root {\n  --space-small: 0.5rem;\n  --color-line: #ccc;\n}");
const problems = (declarations: string) => problemsOf(`.a {\n  ${declarations}\n}`, defined);

test("what is made of tokens passes", () => {
  for (const good of [
    "gap: var(--space-small);",
    "border: var(--space-small) solid var(--color-line);",
    "padding: 0 var(--space-small); width: 100%; flex: 1 1 0;",
    "grid-template-columns: 1fr minmax(0, 2fr); transform: rotate(45deg);",
    "margin: calc(-1 * var(--space-small)); min-height: 100dvh;",
    "color: currentColor; background: transparent; white-space: nowrap;",
    "--own: var(--space-small); gap: var(--own);",
  ]) {
    expect(problems(good), good).toEqual([]);
  }
  expect(problemsOf("@media (width < 600px) { .a { gap: 0; } }", defined)).toEqual([]);
  expect(problemsOf("/* 3px of #fff */ .a:hover { gap: 0; }", defined)).toEqual([]);
});

test("what is not a token is refused, with its line", () => {
  for (const bad of [
    "color: #fff;",
    "color: Red;",
    "background: rgb(0 0 0);",
    "border: 1px solid var(--color-line);",
    "padding: 0 .5rem;",
    "margin: -4px;",
    "width: calc(100% - 3em);",
    "border-radius: 50%;",
    "box-shadow: 0 0 0 var(--color-line);",
    "z-index: 3;",
    "font-weight: 700;",
    "font-weight: bold;",
    "line-height: 1.5;",
    "transition: color 100ms;",
    "background: url(a.png);",
    "gap: var(--space-smal);",
    "gap: var(--space-small, 4px);",
    "outline: none;",
  ]) {
    expect(problems(bad), bad).toHaveLength(1);
    expect(problems(bad)[0], bad).toMatch(/^2: /);
  }
  expect(problemsOf("@media (width < 601px) { .a { gap: 0; } }", defined)).toHaveLength(1);
  expect(problemsOf('@import "other.css";', defined)).toHaveLength(1);
});

test("what is put in a line says how wide it is, because a Stack would stretch it", () => {
  expect(problemsOf(".a {}\n.b {\n  display: inline-flex;\n}", defined)).toEqual([
    "2: a Stack would stretch it: it needs an inline-size, most often fit-content",
  ]);
  expect(problems("max-inline-size: 100%; display: inline-block;")).toHaveLength(1);
  expect(problems("display: inline-flex; inline-size: fit-content;")).toEqual([]);
});

test("a class that is in no style sheet is said", () => {
  const code =
    'import styles from "./A.module.css";\nconst a = [styles.here, styles[tone], styles.gone];';
  expect(missingClasses(code, () => ".here:hover {}")).toEqual(["./A.module.css has no .gone"]);
  expect(missingClasses(code, () => undefined)).toEqual(["there is no ./A.module.css"]);
});
