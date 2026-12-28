import { useState } from "react";
import { expect, test, vi } from "vitest";

import { render, screen, userEvent } from "#test";

import { SearchInput } from "../SearchInput/SearchInput";
import { Filters } from "./Filters";

const nothing = () => undefined;

test("Enter asks the server, and what is filtered is said and can be taken away", async () => {
  const [onSubmit, onClear] = [vi.fn(), vi.fn()];
  render(
    <Filters
      applied={[
        { label: "Client", value: "app" },
        { label: "State", value: "Active" },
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
  await userEvent.click(screen.getByRole("button", { name: "Clear the filters" }));
  expect(onClear).toHaveBeenCalledOnce();
  expect(onSubmit).toHaveBeenCalledOnce();
});

test("who takes the filters away with the keyboard goes on from the first of them", async () => {
  function Sample() {
    const [client, setClient] = useState("app");
    return (
      <Filters
        applied={client === "" ? [] : [{ label: "Client", value: client }]}
        onClear={() => {
          setClient("");
        }}
      >
        <SearchInput label="Client" value={client} onChange={setClient} />
      </Filters>
    );
  }
  render(<Sample />);
  screen.getByRole("button", { name: "Clear the filters" }).focus();
  await userEvent.keyboard("{Enter}");
  expect(screen.queryByRole("button", { name: "Clear the filters" })).toBeNull();
  expect(screen.getByRole("searchbox")).toHaveFocus();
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
