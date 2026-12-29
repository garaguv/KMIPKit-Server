import { expect, test } from "vitest";

import { expectAccessible, render, screen, userEvent } from "#test";

import { JsonTree } from "./JsonTree";

const message = {
  SymmetricKey: {
    UniqueIdentifier: { type: "Enumeration", value: "IDPlaceholder" },
    KeyFormatType: "Raw",
    KeyMaterial: "00ff",
  },
};

test("it is text, whatever the server says", () => {
  render(<JsonTree label="The answer" value={{ name: "<img src=x>" }} secrets="none" />);
  expect(screen.getByText("<img src=x>")).toBeInTheDocument();
  expect(screen.queryByRole("img")).toBeNull();
});

test("its parts close and open", async () => {
  const { container } = render(<JsonTree label="The answer" value={message} secrets="none" />);
  expect(screen.getByRole("list", { name: "The answer" })).toBeInTheDocument();
  expect(screen.getByText("KeyFormatType").closest("li")).toHaveTextContent("KeyFormatTypeRaw");
  expect(screen.getByText("UniqueIdentifier").closest("li")).toHaveTextContent(
    "UniqueIdentifierIDPlaceholderEnumeration",
  );
  await userEvent.click(screen.getByText("SymmetricKey"));
  expect(screen.queryByText("KeyFormatType")).toBeNull();
  await userEvent.click(screen.getByText("SymmetricKey"));
  expect(screen.getByText("KeyFormatType")).toBeInTheDocument();
  await expectAccessible(container);
});

test("a secret is said to be there, and is neither in the page nor in what is copied", async () => {
  const user = userEvent.setup();
  const { container } = render(
    <JsonTree label="The answer" value={message} secrets={new Set(["KeyMaterial"])} />,
  );
  expect(screen.getByText("KeyMaterial").closest("li")).toHaveTextContent(/not shown nor copied/);
  expect(container.innerHTML).not.toContain("00ff");
  await user.click(screen.getByRole("button", { name: "Copy: The answer" }));
  const copied = await navigator.clipboard.readText();
  expect(copied).not.toContain("00ff");
  expect(copied).toContain('"KeyFormatType": "Raw"');
});

test("a value that is very long is cut, and says how long it is", () => {
  render(<JsonTree label="The data" value={{ data: "a".repeat(5000) }} secrets="none" />);
  expect(screen.getByText(/^a+$/).textContent).toHaveLength(1000);
  expect(screen.getByText(/5,000/)).toBeInTheDocument();
});
