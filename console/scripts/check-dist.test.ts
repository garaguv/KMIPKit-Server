// @vitest-environment node
import { expect, test } from "vitest";

import { problemsOf } from "./check-dist.ts";

const page = '<script type="module" src="/assets/index-abcdef12.js"></script><div id="root"></div>';
const withFile = (name: string, text: string) =>
  problemsOf(
    new Map([
      ["index.html", page],
      [name, text],
    ]),
  );
const script = (text: string) => withFile("assets/index-abcdef12.js", text);

test("what the build makes passes", () => {
  expect(script('createElementNS("http://www.w3.org/2000/svg")')).toEqual([]);
  expect(withFile("assets/index-abcdef12.css", ".a{gap:0}")).toEqual([]);
  expect(withFile("licenses.md", "https://example.com")).toEqual([]);
});

test("an address in a text of react-router passes, and the same one that is asked for does not", () => {
  const address = "https://github.com/ungap/url-search-params.";
  expect(script(`warning(ok,"we recommend you load a polyfill such as ${address}")`)).toEqual([]);
  for (const bad of [
    `fetch("${address}")`,
    `fetch("${address.slice(0, -1)}")`,
    `x="${address.slice(0, -1)}"`,
    `x="${address}git"`,
    `x="${address}/index.js"`,
    `x="${address}?q=1"`,
  ]) {
    expect(script(bad), bad).toHaveLength(1);
  }
});

test("what the policy would stop, or is of development, is refused", () => {
  for (const bad of [
    'fetch("https://example.com/x")',
    'new WebSocket("wss://example.com")',
    'x="data:image/png;base64,AAAA"',
    "eval(text)",
    'new Function("a")',
    '{path:"/components"}',
    '{component:"Button",samples:[{}]}',
    "//# sourceMappingURL=index.js.map",
  ]) {
    expect(script(bad), bad).toHaveLength(1);
  }
  for (const bad of [
    "<script>1</script>",
    "<style>a{}</style>",
    '<p style="a">',
    '<p onclick="a">',
  ]) {
    expect(problemsOf(new Map([["index.html", bad]])), bad).toHaveLength(1);
  }
  expect(withFile("assets/index-abcdef12.css", "@import 'a.css'")).toHaveLength(1);
  expect(withFile("examples/session.json", "{}")).toHaveLength(1);
  expect(problemsOf(new Map())).toHaveLength(1);
});
