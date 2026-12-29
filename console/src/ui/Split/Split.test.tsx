import { expect, test } from "vitest";

import { render, screen } from "#test";

import { Split } from "./Split";

test("facts that one has to see are read before what one works with, if the screen says so", () => {
  render(
    <Split asideFirst aside={<p>The facts</p>}>
      <p>The work</p>
    </Split>,
  );
  expect(screen.getByText("The facts").compareDocumentPosition(screen.getByText("The work"))).toBe(
    Node.DOCUMENT_POSITION_FOLLOWING,
  );
});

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
