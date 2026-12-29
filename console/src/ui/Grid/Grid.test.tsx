import { expect, test } from "vitest";

import { render, screen } from "#test";

import { Grid } from "./Grid";

test("it keeps the order of what it has", () => {
  render(
    <Grid gap="medium" fill>
      <p>One</p>
      <p>Two</p>
    </Grid>,
  );
  expect(screen.getAllByText(/One|Two/).map((it) => it.textContent)).toEqual(["One", "Two"]);
});
