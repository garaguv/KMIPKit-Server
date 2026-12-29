import { expect, test } from "vitest";

import { render, screen, within } from "#test";

import { Lifecycle } from "./Lifecycle";

test("its steps are in order, with their dates, and the one of now is said", () => {
  render(
    <Lifecycle
      label="Its life"
      now={1}
      items={[
        {
          label: "Made",
          at: "2026-03-02T09:14:00Z",
          dates: [{ label: "Decrypts from", at: "2027-04-01T00:00:00Z" }],
        },
        { label: "Compromised", at: "2026-11-20T03:02:00Z", tone: "danger" },
        { label: "Destroyed", at: null, tone: "warning" },
      ]}
    />,
  );
  const [made, now, destroyed] = within(
    screen.getByRole("list", { name: "Its life" }),
  ).getAllByRole("listitem");
  expect(made).toHaveTextContent(/^Made.*2026/);
  expect(made).toHaveTextContent(/Decrypts from.*2027/);
  expect(made).not.toHaveAttribute("aria-current");
  expect(now).toHaveAttribute("aria-current", "step");
  // What has not come yet has no date, nor its news.
  expect(destroyed).toHaveTextContent(/^Destroyed$/);
  expect(screen.getAllByRole("img").map((it) => it.getAttribute("aria-label"))).toEqual(["Error"]);
});
