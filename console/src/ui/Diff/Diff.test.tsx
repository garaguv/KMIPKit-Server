import { expect, test } from "vitest";

import { render, screen, userEvent } from "#test";

import { Diff } from "./Diff";

const diff =
  "@@ -14 +14 @@\n-  max: 512\n+  max: 1024\n@@ -66 +66 @@\n-hash: <secret>\n+hash: <secret>\n";

test("each line says with words whether it goes or comes, and its number", () => {
  render(<Diff label="The change" diff={diff} />);
  expect(screen.getByRole("region", { name: "The change" })).toBeInTheDocument();
  expect(screen.getAllByRole("listitem").map((it) => it.textContent)).toEqual([
    "14-Line 14 is taken out:   max: 512",
    "14+Line 14 is put in:   max: 1024",
    "66-Line 66 is taken out: hash: <secret>",
    "66+Line 66 is put in: hash: <secret>",
  ]);
});

test("the keyboard copies it as it came, and scrolls it", async () => {
  const user = userEvent.setup();
  render(<Diff label="The change" diff={diff} />);
  await user.tab();
  await user.keyboard("{Enter}");
  expect(await navigator.clipboard.readText()).toBe(diff);
  await user.tab();
  expect(screen.getByRole("region")).toHaveFocus();
});
