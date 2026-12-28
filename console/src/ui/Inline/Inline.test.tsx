import { expect, test } from "vitest";

import { render, screen } from "#test";

import { Inline } from "./Inline";

test("it keeps the order of what it has", () => {
  render(
    <Inline justify="between" align="end">
      <span>One</span>
      <span>Two</span>
    </Inline>,
  );
  expect(screen.getAllByText(/One|Two/).map((it) => it.textContent)).toEqual(["One", "Two"]);
});
