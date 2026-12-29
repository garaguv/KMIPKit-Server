import { expect, test } from "vitest";

import sheet from "./tokens.css?raw";

const colours = new Map(
  Array.from(
    sheet.matchAll(/--color-([\w-]+): light-dark\((#[0-9a-f]{6})\w*, (#[0-9a-f]{6})\w*\)/g),
    ([, name = "", light = "", dark = ""]) => [name, { light, dark }] as const,
  ),
);

/** The contrast of WCAG 2: the light that each colour gives, and the ratio between both. */
function contrast(one: string, other: string): number {
  const light = (colour: string) => {
    const [red = 0, green = 0, blue = 0] = [1, 3, 5].map((at) => {
      const part = Number.parseInt(colour.slice(at, at + 2), 16) / 255;
      return part <= 0.04045 ? part / 12.92 : ((part + 0.055) / 1.055) ** 2.4;
    });
    return 0.2126 * red + 0.7152 * green + 0.0722 * blue;
  };
  const [less = 0, more = 0] = [light(one), light(other)].sort((a, b) => a - b);
  return (more + 0.05) / (less + 0.05);
}

const surfaces = ["page", "surface", "raised", "sunken"];
const states = ["success", "warning", "danger", "info"];
const pairs: [text: string, surface: string, least: number][] = [
  ...surfaces.flatMap((surface): [string, string, number][] => [
    ["text", surface, 4.5],
    ["text-soft", surface, 4.5],
    ["text-muted", surface, 4.5],
    ["accent", surface, 4.5],
    ["accent-strong", surface, 4.5],
    // What is not text: the line of a control, the focus, and the metals of a key.
    ["line-control", surface, 3],
    ["focus", surface, 3],
    ["brass", surface, 3],
    ["brass-edge", surface, 3],
    ["steel", surface, 3],
    ["steel-edge", surface, 3],
  ]),
  ...states.flatMap((state): [string, string, number][] => [
    [state, `${state}-soft`, 4.5],
    [state, "surface", 4.5],
    ["text", `${state}-soft`, 4.5],
    ["text-muted", `${state}-soft`, 4.5],
  ]),
  ["on-ink", "ink", 4.5],
  ["on-ink", "ink-strong", 4.5],
  ["on-danger", "danger", 4.5],
  ["on-danger", "danger-strong", 4.5],
  ["accent-strong", "accent-soft", 4.5],
  ["on-plate", "plate", 4.5],
  ...["one", "two", "three", "four", "five"].map((face): [string, string, number] => [
    "on-face",
    `face-${face}`,
    4.5,
  ]),
];

test.each(["light", "dark"] as const)("what is read is read: %s", (theme) => {
  const poor = pairs
    .map(([text, surface, least]) => {
      const [one, other] = [colours.get(text), colours.get(surface)];
      if (one === undefined || other === undefined) return `there is no ${text} or no ${surface}`;
      const ratio = contrast(one[theme], other[theme]);
      return ratio < least ? `${text} on ${surface}: ${ratio.toFixed(2)}, less than ${least}` : "";
    })
    .filter((it) => it !== "");
  expect(poor).toEqual([]);
});
