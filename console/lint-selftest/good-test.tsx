// src/features/example/Example.test.tsx breaks nothing
import { expect, test } from "vitest";

import { render, screen } from "#test";

import { Example } from "./Example";

test("it is there", () => {
  render(<Example />);
  expect(screen.getByText("Example")).toBeVisible();
});
