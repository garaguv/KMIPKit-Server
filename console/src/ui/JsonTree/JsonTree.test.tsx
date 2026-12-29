import { expect, test } from "vitest";

import { expectAccessible, render, screen, userEvent } from "#test";

import { JsonTree } from "./JsonTree";

const message = {
  tag: "ResponseMessage",
  value: [
    { tag: "Operation", type: "Enumeration", value: "Get" },
    { tag: "KeyMaterial", type: "ByteString", value: "00ff" },
  ],
};

test("it is text, whatever the server says", () => {
  render(<JsonTree label="The answer" value={{ name: "<img src=x>" }} secrets="none" />);
  expect(screen.getByText("<img src=x>")).toBeInTheDocument();
  expect(screen.queryByRole("img")).toBeNull();
});

test("its parts close and open", async () => {
  const { container } = render(<JsonTree label="The answer" value={message} secrets="none" />);
  expect(screen.getByRole("list", { name: "The answer" })).toBeInTheDocument();
  expect(screen.getByText("Operation").closest("li")).toHaveTextContent("OperationGetEnumeration");
  await userEvent.click(screen.getByText("ResponseMessage"));
  expect(screen.queryByText("Operation")).toBeNull();
  await userEvent.click(screen.getByText("ResponseMessage"));
  expect(screen.getByText("Operation")).toBeInTheDocument();
  await expectAccessible(container);
});

test("a secret is said to be there, and is neither in the page nor in what is copied", async () => {
  const user = userEvent.setup();
  const { container } = render(
    <JsonTree label="The answer" value={message} secrets={new Set(["KeyMaterial"])} />,
  );
  expect(screen.getByText("KeyMaterial").closest("li")).toHaveTextContent(/^not shown nor copied/);
  expect(container.innerHTML).not.toContain("00ff");
  await user.click(screen.getByRole("button", { name: "Copy: The answer" }));
  const copied = await navigator.clipboard.readText();
  expect(copied).not.toContain("00ff");
  expect(copied).toContain('"value": "Get"');
});

test("a value that is very long is cut, and says how long it is", () => {
  render(<JsonTree label="The data" value={{ data: "a".repeat(5000) }} secrets="none" />);
  expect(screen.getByText(/^a+$/).textContent).toHaveLength(1000);
  expect(screen.getByText(/5,000/)).toBeInTheDocument();
});
