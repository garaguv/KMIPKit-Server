import { useState } from "react";
import { expect, test } from "vitest";

import { render, screen, userEvent } from "#test";

import { MaskInput } from "./MaskInput";

test("it takes and gives the names of the bits joined, and nothing when there is none", async () => {
  function Sample() {
    const [value, setValue] = useState<string | undefined>("Encrypt");
    return (
      <>
        <MaskInput
          label="Usage"
          bits={["Sign", "Encrypt", "Decrypt"]}
          value={value}
          onChange={setValue}
        />
        <output>{value ?? "none"}</output>
      </>
    );
  }
  render(<Sample />);
  const said = screen.getByRole("status");
  expect(screen.getByRole("checkbox", { name: "Encrypt" })).toBeChecked();
  await userEvent.click(screen.getByRole("checkbox", { name: "Decrypt" }));
  expect(said).toHaveTextContent("Encrypt|Decrypt");
  await userEvent.click(screen.getByRole("checkbox", { name: "Encrypt" }));
  await userEvent.click(screen.getByRole("checkbox", { name: "Decrypt" }));
  expect(said).toHaveTextContent("none");
  expect(screen.getAllByRole("checkbox")).toHaveLength(3);
});
