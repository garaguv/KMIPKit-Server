import { useState } from "react";
import { expect, test, vi } from "vitest";

import { render, screen, userEvent } from "#test";

import { Form } from "../Form/Form";
import { SearchInput } from "./SearchInput";

test("its button empties it, and the keyboard goes on from the box", async () => {
  function Sample() {
    const [value, setValue] = useState("");
    return <SearchInput label="Setting" value={value} onChange={setValue} />;
  }
  render(<Sample />);
  const box = screen.getByRole("searchbox", { name: "Setting" });
  expect(screen.queryByRole("button")).toBeNull();
  await userEvent.type(box, "limits");
  await userEvent.tab();
  expect(screen.getByRole("button", { name: "Empty: Setting" })).toHaveFocus();
  await userEvent.keyboard("{Enter}");
  expect(box).toHaveValue("");
  expect(box).toHaveFocus();
});

test("in a form, Enter sends it unless what is looked for is in the page", async () => {
  const onSubmit = vi.fn();
  const nothing = () => undefined;
  render(
    <Form submitLabel="Save" onSubmit={onSubmit}>
      <SearchInput label="In the page" apart value="" onChange={nothing} />
      <SearchInput label="In the server" value="" onChange={nothing} />
    </Form>,
  );
  await userEvent.type(screen.getByRole("searchbox", { name: "In the page" }), "{Enter}");
  expect(onSubmit).not.toHaveBeenCalled();
  await userEvent.type(screen.getByRole("searchbox", { name: "In the server" }), "{Enter}");
  expect(onSubmit).toHaveBeenCalledOnce();
});

test("inside of a form Enter looks for it, and sends nothing", async () => {
  const [onSearch, onSubmit] = [vi.fn(), vi.fn()];
  render(
    <form onSubmit={onSubmit}>
      <SearchInput label="Key" value="payroll" onChange={vi.fn()} onSearch={onSearch} />
    </form>,
  );
  await userEvent.type(screen.getByRole("searchbox"), "{Enter}");
  expect(onSearch).toHaveBeenCalledOnce();
  expect(onSubmit).not.toHaveBeenCalled();
});
