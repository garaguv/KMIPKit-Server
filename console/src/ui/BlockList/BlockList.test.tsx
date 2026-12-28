import { useState } from "react";
import { expect, test, vi } from "vitest";

import type { Sentence } from "#lib/sentence";
import { expectAccessible, render, screen, userEvent, waitFor } from "#test";

import { Form } from "../Form/Form";
import type { Finding } from "../Form/findings";
import { TextInput } from "../TextInput/TextInput";
import { BlockList } from "./BlockList";

const onSubmit = vi.fn();
const noErrors: Finding[] = [];

function Clients({ errors = noErrors }: { errors?: Finding[] }) {
  const [value, setValue] = useState([{ name: "backup" }, { name: "" }, { name: "reports" }]);
  return (
    <Form submitLabel="Save" onSubmit={onSubmit} errors={errors}>
      <BlockList
        label="Clients"
        path="clients"
        value={value}
        onChange={setValue}
        title={({ name }) => name}
        addLabel="Add a client"
        blank={() => ({ name: "" })}
        removeLabel="Remove the client"
        removed="Its certificate gets nothing."
      >
        {({ value: client, onChange, path = "" }) => (
          <TextInput
            label="Name"
            path={`${path}.name`}
            value={client.name}
            onChange={(name) => {
              onChange({ ...client, name });
            }}
          />
        )}
      </BlockList>
    </Form>
  );
}
const heads = () =>
  Array.from(screen.getByRole("group", { name: "Clients" }).querySelectorAll("summary"));

test("each is closed with the name of one of its fields, and a new one is open", async () => {
  render(<Clients />);
  expect(heads().map((it) => it.textContent)).toEqual(["backup", "With no name (2)", "reports"]);
  expect(screen.queryByRole("textbox")).toBeNull();
  await userEvent.click(screen.getByRole("button", { name: "Add a client" }));
  expect(screen.getByRole("textbox", { name: "Name" })).toHaveFocus();
  await userEvent.keyboard("app");
  expect(heads()[3]).toHaveTextContent("app");
});

test("to take one out is asked first, and it is that one", async () => {
  const { container } = render(<Clients />);
  await userEvent.click(screen.getByText("backup"));
  const remove = await screen.findByRole("button", { name: "Remove the client" });
  await userEvent.click(remove);
  const dialog = screen.getByRole("dialog", { name: "Remove the client backup?" });
  expect(dialog).toHaveTextContent("Its certificate gets nothing.");
  await expectAccessible(container);
  await userEvent.click(screen.getByRole("button", { name: "Cancel" }));
  expect(heads()).toHaveLength(3);
  expect(remove).toHaveFocus();
  await userEvent.click(remove);
  const [confirm] = screen
    .getAllByRole("button", { name: "Remove the client" })
    .filter((it) => screen.getByRole("dialog").contains(it));
  await userEvent.click(confirm ?? remove);
  await waitFor(() => {
    expect(heads().map((it) => it.textContent)).toEqual(["With no name (1)", "reports"]);
  });
  expect(screen.queryByRole("dialog")).toBeNull();
  expect(screen.getByRole("button", { name: "Add a client" })).toHaveFocus();
  // To confirm it does not send the form it is in.
  expect(onSubmit).not.toHaveBeenCalled();
});

test("what the server found inside of one is said on its head", () => {
  const errors = [{ path: "clients[2].name", why: "is twice" as Sentence }];
  render(<Clients errors={errors} />);
  expect(heads()[2]).toHaveTextContent("1 thing to mend inside");
  expect(heads()[0]).toHaveTextContent(/^backup$/);
});
