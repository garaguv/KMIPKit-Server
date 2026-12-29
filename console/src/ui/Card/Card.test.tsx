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

test("one that goes to a screen has one link, which is its title", () => {
  render(<Card title="Make a key" icon="plus" to="/kmip/create" description="A key to encrypt." />);
  expect(screen.getByRole("link", { name: "Make a key" })).toHaveAttribute("href", "/kmip/create");
  expect(screen.getByRole("heading", { name: "Make a key" })).toBeInTheDocument();
});
