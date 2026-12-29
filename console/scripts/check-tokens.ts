// The look is made of tokens: a style sheet of src/ui/ that writes a colour, a size, a space, a radius,
// a shadow or a time of its own fails. Only tokens.css has them, and fonts.css the letters. A component that asks for a class which is
// not in its style sheet fails too.
import { existsSync, globSync, readFileSync } from "node:fs";
import { join } from "node:path";

/** The colours CSS knows by a name. `transparent`, `currentColor` and those of the system are not here: they are allowed. */
const namedColours =
  "aliceblue antiquewhite aqua aquamarine azure beige bisque black blanchedalmond blue blueviolet brown burlywood cadetblue chartreuse chocolate coral cornflowerblue cornsilk crimson cyan darkblue darkcyan darkgoldenrod darkgray darkgreen darkgrey darkkhaki darkmagenta darkolivegreen darkorange darkorchid darkred darksalmon darkseagreen darkslateblue darkslategray darkslategrey darkturquoise darkviolet deeppink deepskyblue dimgray dimgrey dodgerblue firebrick floralwhite forestgreen fuchsia gainsboro ghostwhite gold goldenrod gray green greenyellow grey honeydew hotpink indianred indigo ivory khaki lavender lavenderblush lawngreen lemonchiffon lightblue lightcoral lightcyan lightgoldenrodyellow lightgray lightgreen lightgrey lightpink lightsalmon lightseagreen lightskyblue lightslategray lightslategrey lightsteelblue lightyellow lime limegreen linen magenta maroon mediumaquamarine mediumblue mediumorchid mediumpurple mediumseagreen mediumslateblue mediumspringgreen mediumturquoise mediumvioletred midnightblue mintcream mistyrose moccasin navajowhite navy oldlace olive olivedrab orange orangered orchid palegoldenrod palegreen paleturquoise palevioletred papayawhip peachpuff peru pink plum powderblue purple rebeccapurple red rosybrown royalblue saddlebrown salmon sandybrown seagreen seashell sienna silver skyblue slateblue slategray slategrey snow springgreen steelblue tan teal thistle tomato turquoise violet wheat white whitesmoke yellow yellowgreen".split(
    " ",
  );
const colour = new RegExp(
  `#[0-9a-f]{3,8}\\b|\\b(?:rgba?|hsla?|hwb|lab|lch|oklab|oklch|color|light-dark)\\(|(?<![\\w-])(?:${namedColours.join("|")})(?![\\w-])`,
  "i",
);
/** A number with a unit. `fr`, `%`, `lh` and `deg` are proportions, and the whole height of the window, or of a frame, is not a size. */
const size = /(?<![\w.-])-?(?:\d+\.?\d*|\.\d+)(?!(?:fr|deg|turn|lh)\b)[a-z]+\b/i;
/** What has no unit, or has words of its own, and is a token too. */
const alwaysTokens =
  /^(?:box-shadow|text-shadow|z-index|font-family|font-size|font-weight|line-height|border-radius)$/;
/** The widths where the page changes, and a Split, which has 944 px in a window of 1280. A variable cannot be used there, so they are written here once. */
const widths = ["600px", "944px", "960px"];

/** What is wrong in a style sheet. `defined` are the names of the tokens. */
export function problemsOf(sheet: string, defined: ReadonlySet<string>): string[] {
  const problems: string[] = [];
  const css = sheet.replace(/\/\*[\s\S]*?\*\//g, (it) => it.replace(/[^\n]/g, " "));
  const lineOf = (index: number) => css.slice(0, index).split("\n").length;
  const own = new Set(Array.from(css.matchAll(/(--[\w-]+)\s*:/g), (it) => it[1]));

  for (const rule of css.matchAll(/@([\w-]+)([^{;]*)[{;]/g)) {
    const [, name = "", rest = ""] = rule;
    const wrong = Array.from(rest.matchAll(/[\d.]+(?:px|r?em|ch|vw)\b/g), ([it]) => it).filter(
      (it) => !widths.includes(it),
    );
    if (name === "import") problems.push(`${lineOf(rule.index)}: no @import`);
    if (wrong.length > 0) {
      problems.push(
        `${lineOf(rule.index)}: the page changes at ${widths.join(" and ")}, not at ${wrong.join(", ")}`,
      );
    }
  }
  for (const { 0: rule, index } of css.matchAll(/[^{};]*\{[^{}]*\}/g)) {
    if (/[{;]\s*display:\s*inline-/.test(rule) && !/[{;]\s*inline-size:/.test(rule)) {
      const line = lineOf(index + rule.length - rule.trimStart().length);
      problems.push(
        `${line}: a Stack would stretch it: it needs an inline-size, most often fit-content`,
      );
    }
  }
  for (const declaration of css.matchAll(
    /(?<=[{;]\s*)(-{0,2}[a-z][\w-]*)\s*:\s*([^;{}]+)(?=[;}])/gi,
  )) {
    const [, property = "", text = ""] = declaration;
    const say = (what: string) => {
      problems.push(`${lineOf(declaration.index)}: ${property}: ${text.trim()}: ${what}`);
    };
    const value = text.replace(/var\(\s*--[\w-]+\s*/g, "(").replace(/\b100(?:dvh|cqb)\b/g, "");
    if (/url\(/i.test(value)) say("a drawing is an Icon, and nothing is brought from outside");
    if (colour.test(value)) say("a colour is a token of tokens.css");
    if (size.test(value)) say("a size, a space or a time is a token of tokens.css");
    if (alwaysTokens.test(property) && /\d|,|\b(?:bold|serif|monospace)\b/.test(value)) {
      say("it is a token of tokens.css");
    }
    if (/^outline(?:-style|-width)?$/.test(property) && /\bnone\b|(?<![\w.-])0\b/.test(value)) {
      say("the focus is always seen");
    }
    for (const [, name = ""] of text.matchAll(/var\(\s*(--[\w-]+)/g)) {
      if (!defined.has(name) && !own.has(name)) say(`tokens.css has no ${name}`);
    }
  }
  return problems;
}

/** The classes that a component asks of its style sheets and they have not: nothing else would say it. */
export function missingClasses(
  code: string,
  sheetOf: (path: string) => string | undefined,
): string[] {
  return Array.from(code.matchAll(/^import (\w+) from "(\.[^"]+\.module\.css)";$/gm)).flatMap(
    ([, name = "", path = ""]) => {
      const sheet = sheetOf(path);
      if (sheet === undefined) return [`there is no ${path}`];
      const has = new Set(Array.from(sheet.matchAll(/\.([a-z][\w-]*)/gi), (it) => it[1]));
      const asked = Array.from(
        code.matchAll(new RegExp(`\\b${name}\\.(\\w+)`, "g")),
        (it) => it[1],
      );
      return [...new Set(asked)]
        .filter((it) => !has.has(it))
        .map((it) => `${path} has no .${it ?? ""}`);
    },
  );
}

export const tokensOf = (sheet: string) =>
  new Set(Array.from(sheet.matchAll(/^\s*(--[\w-]+)\s*:/gm), (it) => it[1] ?? ""));

if (import.meta.main) {
  const src = join(import.meta.dirname, "..", "src");
  const defined = tokensOf(readFileSync(join(src, "ui/tokens.css"), "utf8"));
  const sheets = globSync("**/*.css", { cwd: src }).sort();
  const problems = sheets
    .filter((name) => name !== "ui/tokens.css" && name !== "ui/fonts.css")
    .flatMap((name) =>
      problemsOf(readFileSync(join(src, name), "utf8"), defined).map((it) => `src/${name}:${it}`),
    );
  problems.push(
    ...sheets
      .filter((it) => !it.startsWith("ui/"))
      .map((it) => `src/${it}: CSS is only in src/ui/`),
  );
  for (const name of globSync("ui/**/*.tsx", { cwd: src }).sort()) {
    const sheetOf = (path: string) => {
      const file = join(src, name, "..", path);
      return existsSync(file) ? readFileSync(file, "utf8") : undefined;
    };
    const missing = missingClasses(readFileSync(join(src, name), "utf8"), sheetOf);
    problems.push(...missing.map((it) => `src/${name}: ${it}`));
  }
  if (problems.length > 0) {
    console.error(problems.join("\n"));
    process.exitCode = 1;
  } else {
    console.log(`check:tokens: ${sheets.length} style sheets, every colour and size is a token`);
  }
}
