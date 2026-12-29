import { expect, test } from "vitest";

import { expectAccessible, render, screen, userEvent, within } from "#test";

import { StatusBadge } from "../StatusBadge/StatusBadge";
import { EventList } from "./EventList";

const items = [
  {
    key: "2",
    at: "2026-12-27T18:20:30.118302Z",
    title: "Sign",
    who: "app",
    about: "91b2e7d4",
    status: <StatusBadge tone="success" label="Done" />,
    details: <p>The hash of the line</p>,
  },
  { key: "1", at: "2026-12-27T18:18:41Z", title: "Query", who: "app", details: <p>Another</p> },
];

test("each line says when, what, to what, who and how it ended", () => {
  render(<EventList label="The audit trail" items={items} />);
  const list = screen.getByRole("list", { name: "The audit trail" });
  const [first] = within(list).getAllByRole("listitem");
  for (const said of [/2026/, "Sign", "91b2e7d4", "app", "Done"]) {
    expect(within(first ?? list).getByText(said)).toBeInTheDocument();
  }
  // Its chevron and the blade of the object, and the line without an object has no blade.
  const drawings = screen
    .getAllByRole("listitem")
    .map((it) => it.querySelectorAll('[viewBox="0 0 46 16"]').length);
  expect(drawings).toEqual([1, 0]);
});

test("where nobody is known no room is kept for who, and one alone that is not known leaves its own", () => {
  const { rerender } = render(
    <EventList
      label="What is half done"
      items={items.map((item) => ({ ...item, who: undefined }))}
    />,
  );
  const parts = () => screen.getByText("Query").parentElement?.childElementCount;
  const without = parts();
  expect(screen.queryByText("app")).toBeNull();
  rerender(
    <EventList
      label="What is half done"
      items={items.map((item) => (item.title === "Query" ? { ...item, who: null } : item))}
    />,
  );
  expect(screen.getAllByText("app")).toHaveLength(1);
  expect(parts()).toBe((without ?? 0) + 1);
});

test("a line is pressed whole and opens, and what it has is not drawn until then", async () => {
  const { container } = render(<EventList label="The audit trail" items={items} />);
  expect(screen.queryByRole("button")).toBeNull();
  expect(screen.queryByText("The hash of the line")).toBeNull();
  await userEvent.click(screen.getByText("Sign"));
  expect(await screen.findByText("The hash of the line")).toBeVisible();
  expect(screen.queryByText("Another")).toBeNull();
  await expectAccessible(container);
});

test("each day has its title once, and its lines only their hour", () => {
  const [sign, query] = items;
  render(
    <EventList
      label="The audit trail"
      byDay
      items={[
        { ...sign, key: "3", at: "2026-12-27T12:20:30Z" },
        { ...query, key: "2", at: "2026-12-27T12:18:41Z" },
        { ...query, key: "1", at: "2026-12-24T12:18:41Z" },
      ].map((it) => ({ title: "Sign", details: "", ...it }))}
    />,
  );
  expect(screen.getAllByRole("heading", { level: 2 }).map((it) => it.textContent)).toEqual([
    expect.stringMatching(/^Sunday, December 27, 2026/),
    expect.stringMatching(/^Thursday, December 24, 2026/),
  ]);
  const [first] = screen.getAllByRole("time");
  expect(first).toHaveTextContent(/^\d{1,2}:\d0:30/);
  expect(screen.getAllByRole("listitem")).toHaveLength(3);
});
