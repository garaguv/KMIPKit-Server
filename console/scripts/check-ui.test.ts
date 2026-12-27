// @vitest-environment node
import { expect, test } from "vitest";

import { problemsOf } from "./check-ui.ts";

const index = `import "./tokens.css";

// The components.
export { Button } from "./Button/Button";
export { type ToastText, useToast } from "./Toast/Toast";
export type { Tone } from "./vocabulary";
`;
const files: [string, string][] = [
  ["index.ts", index],
  ["Button/Button.tsx", ""],
  ["Button/Button.test.tsx", "render(<Button />)"],
  ["Button/Button.gallery.tsx", 'component: "Button"'],
];
const without = (name: string) => new Map(files.filter(([file]) => file !== name));

test("a component with its test and its entry passes", () => {
  expect(problemsOf(index, new Map(files))).toEqual([]);
});

test("what is missing is said", () => {
  expect(problemsOf(index, without("Button/Button.test.tsx"))).toHaveLength(1);
  expect(problemsOf(index, without("Button/Button.gallery.tsx"))).toHaveLength(1);
  expect(problemsOf(index, new Map([...files, ["Card/Card.tsx", ""]]))).toEqual([
    "Card: src/ui/index.ts does not give it",
  ]);
  expect(problemsOf('export * from "./Button/Button";', without("Button/Button.tsx"))).toHaveLength(
    1,
  );
});
