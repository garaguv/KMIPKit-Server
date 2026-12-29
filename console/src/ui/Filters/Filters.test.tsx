import { useState } from "react";
import { expect, test, vi } from "vitest";

import { render, screen, userEvent } from "#test";

import { SearchInput } from "../SearchInput/SearchInput";
import { Filters } from "./Filters";

const nothing = () => undefined;

test("Enter asks the server, and what is filtered is said and can be taken away", async () => {
  const [onSubmit, onClear, onRemove] = [vi.fn(), vi.fn(), vi.fn()];
  render(
    <Filters
      applied={[
        { label: "Client", value: "app" },
        { label: "State", value: "Active", onRemove },
      ]}
      onSubmit={onSubmit}
      onClear={onClear}
    >
      <SearchInput label="Client" value="" onChange={nothing} />
    </Filters>,
  );
  expect(screen.getByRole("search", { name: "Filters" })).toBeInTheDocument();
  expect(screen.getByRole("status")).toHaveTextContent("Filtered by Client: app, State: Active.");
  await userEvent.type(screen.getByRole("searchbox"), "{Enter}");
  expect(onSubmit).toHaveBeenCalledOnce();
  expect(screen.queryByRole("button", { name: /^Take away Client/ })).toBeNull();
  await userEvent.click(screen.getByRole("button", { name: "Take away State: Active" }));
  expect(onRemove).toHaveBeenCalledOnce();
  expect(onClear).not.toHaveBeenCalled();
  await userEvent.click(screen.getByRole("button", { name: "Clear the filters" }));
  expect(onClear).toHaveBeenCalledOnce();
  expect(onSubmit).toHaveBeenCalledOnce();
});

test("who takes filters away with the keyboard goes on from the next one, and at the end from the controls", async () => {
  function Sample() {
    const [left, setLeft] = useState(["Client", "State"]);
    return (
      <Filters
        applied={left.map((label) => ({
          label,
          value: "x",
          onRemove: () => {
            setLeft(left.filter((it) => it !== label));
          },
        }))}
        onClear={() => {
          setLeft([]);
        }}
      >
        <SearchInput label="Client" value="" onChange={nothing} />
      </Filters>
    );
  }
  render(<Sample />);
  screen.getByRole("button", { name: "Take away Client: x" }).focus();
  await userEvent.keyboard("{Enter}");
  expect(screen.getByRole("button", { name: "Take away State: x" })).toHaveFocus();
  await userEvent.tab();
  expect(screen.getByRole("button", { name: "Clear the filters" })).toHaveFocus();
  await userEvent.keyboard("{Enter}");
  expect(screen.queryByRole("button")).toBeNull();
  expect(screen.getByRole("searchbox")).toHaveFocus();
});

test("the rest open apart, say how many are in use, and are open when one of them is", async () => {
  const sample = (inUse: number) => (
    <Filters
      applied={[]}
      onClear={nothing}
      more={{ inUse, controls: <SearchInput label="Owner" value="" onChange={nothing} /> }}
    >
      <SearchInput label="Client" value="" onChange={nothing} />
    </Filters>
  );
  const { rerender } = render(sample(0));
  expect(screen.queryByRole("searchbox", { name: "Owner" })).toBeNull();
  await userEvent.click(screen.getByText("More filters"));
  expect(await screen.findByRole("searchbox", { name: "Owner" })).toBeVisible();
  await userEvent.click(screen.getByText("More filters"));
  expect(screen.queryByRole("searchbox", { name: "Owner" })).toBeNull();
  rerender(sample(1));
  expect(screen.getByText("More filters: 1 in use")).toBeInTheDocument();
  expect(await screen.findByRole("searchbox", { name: "Owner" })).toBeVisible();
});

test("what counts as it is written has no button, and Enter does nothing", async () => {
  render(
    <Filters applied={[]} onClear={nothing}>
      <SearchInput label="Client" value="" onChange={nothing} />
    </Filters>,
  );
  await userEvent.type(screen.getByRole("searchbox"), "{Enter}");
  expect(screen.queryByRole("button")).toBeNull();
  expect(screen.getByRole("status")).toBeEmptyDOMElement();
});

test("what is wrong in the rest is shown when it is sent", async () => {
  const onSubmit = vi.fn();
  render(
    <Filters
      applied={[]}
      onClear={nothing}
      onSubmit={onSubmit}
      more={{ inUse: 0, controls: <input aria-label="Request" required /> }}
    >
      <SearchInput label="Client" value="" onChange={nothing} />
    </Filters>,
  );
  // It was opened, and closed again.
  await userEvent.click(screen.getByRole("button", { name: "More filters" }));
  await userEvent.click(screen.getByRole("button", { name: "More filters" }));
  expect(screen.queryByRole("textbox", { name: "Request" })).toBeNull();
  await userEvent.click(screen.getByRole("button", { name: "Search" }));
  expect(onSubmit).not.toHaveBeenCalled();
  expect(screen.getByRole("textbox", { name: "Request" })).toBeVisible();
});
