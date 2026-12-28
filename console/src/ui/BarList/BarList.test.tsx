import { expect, test } from "vitest";

import { render, screen } from "#test";

import { BarList } from "./BarList";

const widths = (container: Element) =>
  Array.from(container.querySelectorAll("rect"), (it) => it.getAttribute("width"));

test("each kind has its number in words, and a bar of its size", () => {
  const { container } = render(
    <BarList
      label="Requests by operation"
      items={[
        { label: "Get", value: 1000 },
        { label: "Create", value: 250 },
      ]}
    />,
  );
  expect(screen.getByRole("list", { name: "Requests by operation" })).toBeInTheDocument();
  expect(screen.getAllByRole("listitem").map((it) => it.textContent)).toEqual([
    "Get1,000",
    "Create250",
  ]);
  expect(widths(container)).toEqual(["100%", "25%"]);
});

test("with nothing counted there is no bar", () => {
  const { container } = render(
    <BarList label="Requests" items={[{ label: "Get", value: 0 }]} format={(it) => `${it} s`} />,
  );
  expect(widths(container)).toEqual(["0%"]);
  expect(screen.getByRole("listitem")).toHaveTextContent("0 s");
});
