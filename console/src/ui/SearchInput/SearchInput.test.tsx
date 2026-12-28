import { useState } from "react";
import { expect, test } from "vitest";

import { render, screen, userEvent } from "#test";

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
