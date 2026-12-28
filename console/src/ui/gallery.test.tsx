import { describe, expect, test } from "vitest";

import { expectAccessible, render } from "#test";

import { entries } from "./gallery";

// Whatever is added to the gallery is looked at here, with nothing to write.
describe.each(entries)("$component", ({ about, samples }) => {
  test("it says when to use it", () => {
    expect(about).not.toBe("");
    expect(samples).not.toHaveLength(0);
  });

  test.each(samples)("axe finds nothing wrong: $title", async ({ show: Show }) => {
    const { container } = render(<Show />);
    await expectAccessible(container);
  });
});
