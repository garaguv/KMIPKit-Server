import { expect, test } from "vitest";

import { render, screen } from "#test";

import { Split } from "./Split";

test("what one works with is read before its facts", () => {
  render(
    <Split follows aside={<p>The facts</p>}>
      <p>The work</p>
    </Split>,
  );
  const work = screen.getByText("The work");
  expect(work.compareDocumentPosition(screen.getByText("The facts"))).toBe(
    Node.DOCUMENT_POSITION_FOLLOWING,
  );
});
