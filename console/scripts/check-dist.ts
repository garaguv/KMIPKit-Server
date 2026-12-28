// Reads dist/, after `npm run build`, as the browser will under the policy of the console (decision 0100):
// nothing inside the page, nothing from another place, and nothing that is only for development.
import { globSync, readFileSync } from "node:fs";
import { join } from "node:path";

/** Addresses that are in the code as names or as texts, of React, of react-router and of `Link`, and are never asked for. */
const names = [
  /^http:\/\/www\.w3\.org\/(?:1998\/Math\/MathML|1999\/xlink|1999\/xhtml|2000\/svg|XML\/1998\/namespace)$/,
  /^https:\/\/react\.dev\/errors\/$/,
  /^https:\/\/reactrouter\.com\/en\/main\/routers\/picking-a-router\.$/,
  // In a warning of `useSearchParams` of react-router, for a browser without URLSearchParams: a text, never asked for.
  /^https:\/\/github\.com\/ungap\/url-search-params\.$/,
  /^https?:\/\/localhost$/,
  /^http:\/\/console\.invalid$/,
];

/** What is wrong in the files of dist/, given their texts by their names. */
export function problemsOf(files: ReadonlyMap<string, string>): string[] {
  const problems: string[] = [];
  if (!files.has("index.html")) problems.push("index.html is not there: run `npm run build` first");
  for (const [name, text] of files) {
    const refuse = (what: string) => problems.push(`dist/${name}: ${what}`);
    if (name === "licenses.md") continue;
    if (!/^(?:index\.html|assets\/[\w.-]+-[\w-]{8}\.(?:js|css|svg))$/.test(name)) {
      refuse(
        "a file is index.html, licenses.md, or a script, a style sheet or a drawing with its hash",
      );
      continue;
    }
    // One that is a name is not asked for: inside of a fetch() it is refused too.
    for (const [, asked, address = ""] of text.matchAll(
      /(\bfetch\(\s*["'`])?(\b(?:https?|wss?):\/\/[^\s"'`\\)<>]*)/g,
    )) {
      if (asked !== undefined || !names.some((it) => it.test(address)))
        refuse(`it names another place: ${address}`);
    }
    if (/["'`(=\s]data:[\w+.-]+\/[\w+.-]+[;,]/.test(text)) refuse("it has a data: address");
    if (/\beval\(|\bnew Function\(/.test(text)) refuse("it makes code from a text");
    if (text.includes("sourceMappingURL=")) refuse("it names a source map");
    if (name.endsWith(".html")) {
      if (/<script(?![^>]*\ssrc=)/i.test(text)) refuse("it has a script inside");
      if (/<style|\sstyle=/i.test(text)) refuse("it has a style inside");
      if (/\son\w+=/i.test(text)) refuse("it has a script in an attribute");
    }
    if (name.endsWith(".css") && /@import|url\(/i.test(text)) refuse("it brings something else");
    // The path of the gallery, a key that every entry of it has, and words of the mock.
    if (/["'`]\/components["'`]|\bsamples:\s*\[|mock-of-the-server|The mock has no/.test(text)) {
      refuse("it has something of the gallery or of the mock");
    }
  }
  return problems;
}

if (import.meta.main) {
  const dist = join(import.meta.dirname, "..", "dist");
  const list = globSync("**/*", { cwd: dist, withFileTypes: true }).filter((it) => it.isFile());
  const files = new Map(
    list.map((it) => {
      const path = join(it.parentPath, it.name);
      return [path.slice(dist.length + 1), readFileSync(path, "utf8")];
    }),
  );
  const problems = problemsOf(files);
  if (problems.length > 0) {
    console.error(problems.join("\n"));
    process.exitCode = 1;
  } else {
    console.log(
      `check:dist: ${files.size} files, with nothing inside the page nor from another place`,
    );
  }
}
