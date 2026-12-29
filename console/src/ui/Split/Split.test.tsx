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

test("what comes next is in the columns, for a long aside to leave no hole, and is read the last", () => {
  render(
    <Split aside={<p>The facts</p>} after={<p>The list</p>}>
      <p>The work</p>
    </Split>,
  );
  const [work, facts, list] = ["The work", "The facts", "The list"].map((it) =>
    screen.getByText(it),
  );
  if (!work || !facts || !list) throw new Error("Something is not there.");
  expect(work.compareDocumentPosition(facts)).toBe(Node.DOCUMENT_POSITION_FOLLOWING);
  expect(facts.compareDocumentPosition(list)).toBe(Node.DOCUMENT_POSITION_FOLLOWING);
  const columns = facts.parentElement?.parentElement;
  expect(list.parentElement?.parentElement).toBe(columns);
  expect(columns).toHaveClass(/long/);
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
