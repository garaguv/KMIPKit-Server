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

test("bars that stand have the same words, and their height is that of the number", () => {
  const { container } = render(
    <BarList
      upright
      label="How long"
      items={[
        { label: "Up to 1 second", short: "≤ 1 s", value: 4 },
        { label: "Longer", value: 1 },
      ]}
    />,
  );
  expect(screen.getByRole("list", { name: "How long" })).toBeInTheDocument();
  expect(screen.getByText("Up to 1 second")).toBeInTheDocument();
  expect(screen.getByText("≤ 1 s")).toHaveAttribute("aria-hidden", "true");
  const standing = Array.from(container.querySelectorAll("rect[y]"), (it) => [
    it.getAttribute("y"),
    it.getAttribute("height"),
  ]);
  expect(standing).toEqual([
    ["0%", "100%"],
    ["75%", "25%"],
  ]);
});

test("one that has where its things are is a link to them", () => {
  render(<BarList label="Objects" items={[{ label: "Active", value: 3, to: "/objects?a=b" }]} />);
  expect(screen.getByRole("link", { name: "Active" })).toHaveAttribute("href", "/objects?a=b");
});
