import { expect, test } from "vitest";

import { render, screen } from "#test";

import { Card } from "./Card";

test("its title is a heading of the level it is told", () => {
  render(
    <Card title="Backend" level={3}>
      <p>Software</p>
    </Card>,
  );
  expect(screen.getByRole("heading", { level: 3, name: "Backend" })).toBeInTheDocument();
  expect(screen.getByText("Software")).toBeInTheDocument();
});
