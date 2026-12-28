// Proves the rules of the folders: every file of lint-selftest/ breaks one, and ESLint has to refuse it
// for that rule and for no other. The first line of a file says where in src/ it is read as if it were,
// and what it breaks:
//
//     // src/features/example/Example.tsx breaks no-restricted-syntax: html
//     // src/features/example/Example.tsx breaks nothing
//
// The word after the colon is a text of `refusals` (eslint.folders.js): a rule that is used for several
// things has to refuse the file for the right one.
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";

import { ESLint } from "eslint";
import tseslint from "typescript-eslint";

import { refusals } from "../eslint.folders.js";

const root = join(import.meta.dirname, "..");
const folder = join(root, "lint-selftest");
/** What has to be proven besides every text of `refusals`: the rules that have a text of their own. */
const others = [
  "react/no-danger",
  "no-eval",
  "no-implied-eval",
  "no-new-func",
  "no-script-url",
  "@typescript-eslint/no-explicit-any",
  "@typescript-eslint/ban-ts-comment",
  "jsx-a11y/no-static-element-interactions",
  "jsx-a11y/label-has-associated-control",
  "react-hooks/rules-of-hooks",
];
const texts: Partial<Record<string, string>> = refusals;

// The files are not in the project, so the rules that need its types are left out: they are not of the folders.
const eslint = new ESLint({
  cwd: root,
  overrideConfig: {
    files: ["src/**/*.{ts,tsx}"],
    ...tseslint.configs.disableTypeChecked,
    languageOptions: { parserOptions: { project: false, program: null, projectService: false } },
  },
});

const problems: string[] = [];
const proven = new Set<string>();
const names = readdirSync(folder).sort();
for (const name of names) {
  const text = readFileSync(join(folder, name), "utf8");
  const head = /^\/\/ (\S+) breaks (?:nothing|(\S+?)(?:: (\w+))?)$/.exec(
    text.split("\n", 1)[0] ?? "",
  );
  const filePath = head?.[1];
  if (filePath === undefined) {
    problems.push(`${name}: its first line does not say what it breaks`);
    continue;
  }
  const rule = head?.[2];
  const key = head?.[3];
  const wanted = key === undefined ? "" : texts[key];
  if (wanted === undefined) {
    problems.push(`${name}: eslint.folders.js has no text "${key ?? ""}"`);
    continue;
  }
  const [result] = await eslint.lintText(text, { filePath: join(root, filePath) });
  const found = result?.messages ?? [];
  // A comment that tries to turn a rule off is itself a warning, and the rule still has to refuse.
  const right = found.filter((it) => it.ruleId === rule && it.message.includes(wanted));
  for (const other of found.filter((it) => !right.includes(it) && it.severity === 2)) {
    problems.push(
      `${name}: refused for something else: ${other.ruleId ?? "parser"}: ${other.message}`,
    );
  }
  if (rule === undefined) continue;
  if (right.length === 0) {
    problems.push(
      `${name}: ESLint does not refuse it for ${rule}${key === undefined ? "" : `: ${key}`}`,
    );
  } else {
    proven.add(key ?? rule);
  }
}
for (const needed of [...Object.keys(refusals), ...others]) {
  if (!proven.has(needed)) problems.push(`no file of lint-selftest/ proves ${needed}`);
}

if (problems.length > 0) {
  console.error(problems.join("\n"));
  process.exitCode = 1;
} else {
  console.log(`lint:selftest: ${names.length} files, ${proven.size} rules proven`);
}
