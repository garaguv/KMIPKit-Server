import { useState } from "react";
import { expect, test } from "vitest";

import type { Sentence } from "#lib/sentence";
import { render, screen, userEvent } from "#test";

import { Form } from "../Form/Form";
import { NumberInput } from "../NumberInput/NumberInput";
import { TextInput } from "../TextInput/TextInput";
import { ItemList } from "./ItemList";

const said = () => JSON.parse(screen.getByRole("status").textContent) as unknown;

function Texts({ ordered = false }: { ordered?: boolean }) {
  const [value, setValue] = useState(["a", "b", "c"]);
  return (
    <>
      <ItemList
        label="Keys"
        path="keys"
        ordered={ordered}
        addLabel="Add a key"
        blank={() => ""}
        value={value}
        onChange={setValue}
      >
        {(item) => <TextInput {...item} />}
      </ItemList>
      <output>{JSON.stringify(value)}</output>
    </>
  );
}

test("one is added, written and taken out with the keyboard, which is never lost", async () => {
  render(<Texts />);
  screen.getByRole("button", { name: "Add a key" }).focus();
  await userEvent.keyboard("{Enter}");
  expect(screen.getByRole("textbox", { name: "Keys, 4" })).toHaveFocus();
  await userEvent.keyboard("d");
  expect(said()).toEqual(["a", "b", "c", "d"]);
  await userEvent.click(screen.getByRole("button", { name: "Remove: Keys, 2" }));
  expect(said()).toEqual(["a", "c", "d"]);
  expect(screen.getByRole("button", { name: "Add a key" })).toHaveFocus();
});

test("in an order that counts each is moved, and the focus goes with it", async () => {
  render(<Texts ordered />);
  expect(screen.getByRole("button", { name: "Move up: Keys, 1" })).toBeDisabled();
  screen.getByRole("button", { name: "Move up: Keys, 3" }).focus();
  await userEvent.keyboard("{Enter}");
  expect(said()).toEqual(["a", "c", "b"]);
  expect(screen.getByRole("button", { name: "Move up: Keys, 2" })).toHaveFocus();
  await userEvent.keyboard("{Enter}");
  expect(said()).toEqual(["c", "a", "b"]);
  // It is the first now, and can only go down.
  expect(screen.getByRole("button", { name: "Move down: Keys, 1" })).toHaveFocus();
  await userEvent.keyboard("{Enter}");
  expect(said()).toEqual(["a", "c", "b"]);
});

test("what was written in one stays with it when another is taken out", async () => {
  function Numbers() {
    const [value, setValue] = useState<(number | undefined)[]>([1, 2, 3]);
    return (
      <ItemList
        label="Ports"
        addLabel="Add a port"
        blank={() => undefined}
        value={value}
        onChange={setValue}
      >
        {(item) => <NumberInput {...item} />}
      </ItemList>
    );
  }
  render(<Numbers />);
  await userEvent.type(screen.getByRole("textbox", { name: "Ports, 2" }), "x");
  await userEvent.click(screen.getByRole("button", { name: "Remove: Ports, 1" }));
  expect(screen.getByRole("textbox", { name: "Ports, 1" })).toHaveValue("2x");
  expect(screen.getByRole("textbox", { name: "Ports, 2" })).toHaveValue("3");
});

test("each says what the server found in it, until the list is another", async () => {
  const errors = [{ path: "keys[1]", why: "is twice" as Sentence }];
  render(
    <Form submitLabel="Save" onSubmit={() => undefined} errors={errors}>
      <Texts />
    </Form>,
  );
  expect(screen.getByRole("textbox", { name: "Keys, 2" })).toHaveAccessibleDescription("is twice");
  await userEvent.click(screen.getByRole("button", { name: "Remove: Keys, 1" }));
  expect(screen.queryByText("is twice")).toBeNull();
});

test("what is added is chosen when it is not always the same, and has its name", async () => {
  function Attributes() {
    const [value, setValue] = useState<string[]>([]);
    const left = ["Comment", "Name"].filter((it) => !value.includes(it));
    return (
      <ItemList
        label="Attributes"
        addLabel="Add an attribute"
        choices={left.map((it) => ({ value: it, label: it }))}
        blank={(choice) => choice}
        title={(item) => item}
        value={value}
        onChange={setValue}
      >
        {({ label }) => <TextInput label={label} value="" onChange={() => undefined} />}
      </ItemList>
    );
  }
  render(<Attributes />);
  expect(screen.getByText("There is none.")).toBeInTheDocument();
  const add = screen.getByRole("button", { name: "Add an attribute" });
  await userEvent.selectOptions(screen.getByRole("combobox"), "Name");
  await userEvent.click(add);
  expect(screen.getByRole("textbox", { name: "Name" })).toHaveFocus();
  // The one that was chosen is gone, and the other is the one that is seen.
  await userEvent.click(add);
  expect(screen.getByRole("textbox", { name: "Comment" })).toBeInTheDocument();
  expect(add).toBeDisabled();
});
