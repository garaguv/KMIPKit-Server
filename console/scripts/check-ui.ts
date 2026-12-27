// Every component that src/ui/index.ts gives has its test and its entry in the gallery, and every
// component of src/ui/ is given by it: what nobody can find is written twice.
import { globSync, readFileSync } from "node:fs";
import { join } from "node:path";

/** What is wrong, given the text of index.ts and that of the files of src/ui/, by their name from there. */
export function problemsOf(index: string, files: ReadonlyMap<string, string>): string[] {
  const problems: string[] = [];
  const given = new Set<string>();
  const statements = index
    .replace(/\/\/.*$/gm, "")
    .split(";")
    .map((it) => it.trim())
    .filter(
      (it) => it !== "" && !/^import "\.\/\w+\.css"$/.test(it) && !it.startsWith("export type "),
    );
  for (const statement of statements) {
    const [, names = "", from = ""] =
      /^export \{([^}]*)\} from "\.\/([^"]+)"$/s.exec(statement) ?? [];
    if (from === "")
      problems.push(`index.ts: a line is export { … } from "./Folder/File": ${statement}`);
    for (const name of names.split(",").map((it) => it.replace(/^\s*type\s.*/s, "").trim())) {
      if (!/^[A-Z]/.test(name)) continue;
      given.add(name);
      const folder = from.split("/")[0] ?? "";
      const has = (ending: string, what: RegExp) =>
        [...files].some(
          ([file, text]) =>
            file.startsWith(`${folder}/`) && file.endsWith(ending) && what.test(text),
        );
      if (!has(".test.tsx", new RegExp(`<${name}\\b`))) {
        problems.push(`${name}: no test of src/ui/${folder}/ renders it`);
      }
      if (!has(".gallery.tsx", new RegExp(`component: "${name}"`))) {
        problems.push(
          `${name}: it has no entry in the gallery (src/ui/${folder}/${name}.gallery.tsx)`,
        );
      }
    }
  }
  for (const file of files.keys()) {
    const name = /^(\w+)\/\1\.tsx$/.exec(file)?.[1];
    if (name !== undefined && !given.has(name))
      problems.push(`${name}: src/ui/index.ts does not give it`);
  }
  return problems;
}

if (import.meta.main) {
  const ui = join(import.meta.dirname, "..", "src", "ui");
  const names = globSync("**/*.{ts,tsx}", { cwd: ui });
  const files = new Map(names.map((name) => [name, readFileSync(join(ui, name), "utf8")]));
  const problems = problemsOf(files.get("index.ts") ?? "", files);
  if (problems.length > 0) {
    console.error(problems.join("\n"));
    process.exitCode = 1;
  } else {
    console.log("check:ui: every component has its test and its entry in the gallery");
  }
}
