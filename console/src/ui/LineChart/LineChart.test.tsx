import { expect, test } from "vitest";

import { expectAccessible, render, screen, userEvent, within } from "#test";

import { LineChart } from "./LineChart";

const points = [
  { at: "2026-12-27T18:20:00Z", value: 10 },
  { at: "2026-12-27T18:20:15Z", value: 40 },
  { at: "2026-12-27T18:21:00Z", value: 20 },
];

test("the line goes by the time and by the value, from 0", () => {
  const { container } = render(<LineChart label="Requests" points={points} />);
  expect(container.querySelector("path")).toHaveAttribute("d", "M0 75L25 0L100 50");
  expect(screen.getByRole("figure")).toHaveTextContent("Requests20");
});

test("its values are a table, the newest first, that the keyboard opens", async () => {
  const { container } = render(
    <LineChart label="How long they took" points={points} format={(it) => `${it} ms`} />,
  );
  expect(screen.queryByRole("table")).toBeNull();
  await userEvent.click(screen.getByText("The values"));
  const rows = within(screen.getByRole("table", { name: "How long they took" })).getAllByRole(
    "row",
  );
  expect(rows.slice(1).map((row) => within(row).getByRole("cell").textContent)).toEqual([
    "20 ms",
    "40 ms",
    "10 ms",
  ]);
  await expectAccessible(container);
});

test.each([[[]], [points.slice(0, 1)]])(
  "with less than two there is no line, and it says so",
  (few) => {
    const { container } = render(<LineChart label="Requests" points={few} />);
    expect(container.querySelector("svg")).toBeNull();
    expect(screen.getByText(/The line begins with the second/)).toBeInTheDocument();
  },
);

test("a number that is always 0 is a line at the foot", () => {
  const { container } = render(
    <LineChart label="Requests" points={points.map((it) => ({ ...it, value: 0 }))} />,
  );
  expect(container.querySelector("path")).toHaveAttribute("d", "M0 100L25 100L100 100");
});

test("until there is a line it may say what is known already", () => {
  render(<LineChart label="Requests" points={[]} waiting="12 since it started" />);
  expect(screen.getByRole("figure")).toHaveTextContent("Requests12 since it started");
  expect(screen.queryByText(/The line begins/)).toBeNull();
});

test("the one that leads has the half of its scale too", () => {
  render(<LineChart size="large" label="Requests" points={points} />);
  expect(screen.getAllByText(/^(40|20|0)$/).map((it) => it.textContent)).toEqual([
    "20",
    "40",
    "20",
    "0",
  ]);
});
