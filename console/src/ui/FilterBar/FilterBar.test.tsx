import { useState } from "react";
import { expect, test } from "vitest";

import { expectAccessible, fireEvent, render, screen, userEvent, within } from "#test";

import { FilterBar, type Filtered, filtersOf } from "./FilterBar";
import { fields } from "./FilterBar.gallery";

const none: Filtered = { query: "", filters: [] };

/** Draws it, and gives what it was told, the last at the end. */
function draw(value: Filtered = none, error?: Error) {
  const told: Filtered[] = [];
  function Around() {
    const [filtered, setFiltered] = useState(value);
    return (
      <FilterBar
        fields={fields}
        text={{ field: "text", label: "a name" }}
        value={filtered}
        error={error}
        onChange={(next) => {
          told.push(next);
          setFiltered(next);
        }}
      />
    );
  }
  return { told, ...render(<Around />) };
}
const bar = () => screen.getByRole("combobox", { name: "Search" });
const offered = () => screen.queryAllByRole("option").map((it) => it.textContent);

test("what may come next is offered, taken with the keyboard, and asked with Enter", async () => {
  const { told, container } = draw();
  await userEvent.click(bar());
  expect(offered()[0]).toBe("nameName");
  await userEvent.keyboard("sta");
  expect(offered()).toEqual(["stateState"]);
  await userEvent.keyboard("{ArrowDown}");
  expect(bar()).toHaveAttribute("aria-activedescendant", screen.getByRole("option").id);
  await userEvent.keyboard("{Enter}");
  expect(bar()).toHaveValue("state");
  await userEvent.keyboard("{ArrowDown}{Tab}");
  expect(bar()).toHaveValue("state: ");
  expect(offered()).toHaveLength(3);
  await expectAccessible(container);
  await userEvent.click(screen.getByRole("option", { name: /^Active/ }));
  expect(bar()).toHaveValue("state: Active ");
  expect(told).toEqual([]);
  await userEvent.type(bar(), "pay{Enter}");
  expect(told).toEqual([{ query: "state: Active pay", filters: [] }]);
  expect(filtersOf(told[0] ?? none, fields, "text")).toEqual([
    { field: "state", op: "is", values: ["Active"] },
    { field: "text", op: "contains", values: ["pay"] },
  ]);
  expect(screen.queryByRole("listbox")).toBeNull();
});

test("what is taken does not move later the place in which one writes", async () => {
  draw();
  await userEvent.click(bar());
  await userEvent.keyboard("sta{ArrowDown}");
  fireEvent.keyDown(bar(), { key: "Enter" });
  expect(bar()).toHaveValue("state");
  expect(bar()).toHaveProperty("selectionStart", 5);
  await userEvent.keyboard("{Home}");
  await new Promise(requestAnimationFrame);
  expect(bar()).toHaveProperty("selectionStart", 0);
});

test("Escape puts away what is offered, and the arrows go round and back to what is written", async () => {
  draw();
  await userEvent.click(bar());
  await userEvent.keyboard("{Escape}");
  expect(screen.queryByRole("listbox")).toBeNull();
  await userEvent.keyboard("{ArrowUp}");
  expect(screen.getAllByRole("option").at(-1)).toHaveAttribute("aria-selected", "true");
  await userEvent.keyboard("{ArrowDown}");
  expect(bar()).not.toHaveAttribute("aria-activedescendant");
});

test("what cannot be read is said when it is asked for, the list stays, and it goes when it is mended", async () => {
  const { told, container } = draw();
  await userEvent.type(bar(), "state: Asleep");
  expect(screen.queryByRole("alert")).toBeNull();
  await userEvent.keyboard("{Enter}");
  expect(screen.getByRole("alert")).toHaveTextContent("Asleep is no value of that field.");
  expect(bar()).toBeInvalid();
  expect(told).toEqual([]);
  await expectAccessible(container);
  await userEvent.keyboard("{Backspace}");
  expect(screen.queryByRole("alert")).toBeNull();
});

test("a filter is added by its parts, with one value or with several", async () => {
  const { told } = draw({ query: "pay", filters: [] });
  await userEvent.click(screen.getByRole("button", { name: "Add a filter" }));
  let dialog = within(screen.getByRole("dialog", { name: "Add a filter" }));
  await userEvent.selectOptions(
    dialog.getByRole("combobox", { name: "What is looked at" }),
    "State",
  );
  await userEvent.selectOptions(
    dialog.getByRole("combobox", { name: "How it is compared" }),
    "is one of",
  );
  await userEvent.click(dialog.getByRole("checkbox", { name: "Active" }));
  await userEvent.click(dialog.getByRole("checkbox", { name: "Destroyed" }));
  await userEvent.click(dialog.getByRole("button", { name: "Apply" }));
  const state = { field: "state", op: "is", values: ["Active", "Destroyed"] };
  expect(told.at(-1)).toEqual({ query: "pay", filters: [state] });

  await userEvent.click(screen.getByRole("button", { name: "Add a filter" }));
  dialog = within(screen.getByRole("dialog"));
  await userEvent.selectOptions(
    dialog.getByRole("combobox", { name: "How it is compared" }),
    "is one of",
  );
  await userEvent.type(dialog.getByRole("textbox", { name: "Values" }), "one{Enter}the other, two");
  await userEvent.click(dialog.getByRole("button", { name: "Apply" }));
  expect(told.at(-1)?.filters).toEqual([
    state,
    { field: "name", op: "is", values: ["one", "the other, two"] },
  ]);
  await userEvent.click(screen.getByRole("button", { name: "Add a filter" }));
  dialog = within(screen.getByRole("dialog"));
  await userEvent.selectOptions(
    dialog.getByRole("combobox", { name: "How it is compared" }),
    "does not exist",
  );
  expect(dialog.queryByRole("textbox")).toBeNull();
  await userEvent.click(dialog.getByRole("button", { name: "Apply" }));
  expect(told.at(-1)?.filters[2]).toEqual({ field: "name", op: "does_not_exist", values: [] });
});

test("a filter is changed, turned round, left without effect and taken away, each at once", async () => {
  const { told, container } = draw({
    query: "",
    filters: [{ field: "length", op: "is", values: ["256"] }],
  });
  const does = async (pill: string, action: string) => {
    await userEvent.click(screen.getByRole("button", { name: pill }));
    await userEvent.click(screen.getByRole("menuitem", { name: action }));
    return told.at(-1)?.filters;
  };
  expect(await does("Length: 256", "Exclude it")).toEqual([
    { field: "length", op: "is_not", values: ["256"] },
  ]);
  expect(await does("Length: not 256", "Leave it without effect")).toEqual([
    { field: "length", op: "is_not", values: ["256"], off: true },
  ]);
  expect(filtersOf(told.at(-1) ?? none, fields, "text")).toEqual([]);
  await expectAccessible(container);
  await userEvent.click(screen.getByRole("button", { name: "Length: not 256 (off)" }));
  await userEvent.click(screen.getByRole("menuitem", { name: "Change the filter" }));
  const dialog = within(screen.getByRole("dialog"));
  const length = dialog.getByRole("textbox", { name: "Value" });
  await userEvent.clear(length);
  await userEvent.type(length, "128");
  await userEvent.click(dialog.getByRole("button", { name: "Apply" }));
  expect(await does("Length: not 128 (off)", "Make it count again")).toEqual([
    { field: "length", op: "is_not", values: ["128"] },
  ]);
  expect(await does("Length: not 128", "Take it away")).toEqual([]);
  expect(screen.getByRole("button", { name: "Add a filter" })).toHaveFocus();
});

test("all is taken away at once, and what the server finds wrong is said at the bar", async () => {
  const error = Object.assign(new Error("no"), {
    problem: { errors: [{ path: "filter[0].values[0]", why: "cannot be" }] },
  });
  const { told } = draw(
    { query: "pay", filters: [{ field: "state", op: "is", values: ["Active"] }] },
    error,
  );
  expect(screen.getByRole("alert")).toHaveTextContent("filter[0].values[0]: cannot be");
  await userEvent.click(screen.getByRole("button", { name: "Take all away" }));
  expect(told).toEqual([none]);
  expect(bar()).toHaveValue("");
});
