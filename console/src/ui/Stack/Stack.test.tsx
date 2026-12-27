import { expect, test } from "vitest";

import { render, screen } from "#test";

import { Stack } from "./Stack";

test("it keeps the order of what it has", () => {
  render(
    <Stack gap="small">
      <p>One</p>
      <p>Two</p>
    </Stack>,
  );
  expect(screen.getAllByText(/One|Two/).map((it) => it.textContent)).toEqual(["One", "Two"]);
});
