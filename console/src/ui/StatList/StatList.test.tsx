import { expect, test } from "vitest";

import { render, screen, within } from "#test";

import { StatList } from "./StatList";

test("each number goes with its name, and a state has a word", () => {
  render(
    <StatList
      items={[
        { label: "Objects", value: "1,200" },
        { label: "Keys that are gone", value: "1", hint: "of 1,200", tone: "warning" },
      ]}
    />,
  );
  expect(screen.getAllByRole("term").map((it) => it.textContent)).toEqual([
    "Objects",
    "Keys that are gone",
  ]);
  const [objects, gone, hint] = screen.getAllByRole("definition");
  expect(objects).toHaveTextContent("1,200");
  expect(gone).toHaveTextContent("1");
  expect(within(gone ?? document.body).getByRole("img", { name: "Warning" })).toBeInTheDocument();
  expect(hint).toHaveTextContent("of 1,200");
});
