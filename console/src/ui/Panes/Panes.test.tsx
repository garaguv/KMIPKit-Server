import { useState } from "react";
import { expect, test } from "vitest";

import type { Sentence } from "#lib/sentence";
import { render, screen, userEvent, waitFor, within } from "#test";

import { Form } from "../Form/Form";
import { GoTo } from "../GoTo/GoTo";
import { TextInput } from "../TextInput/TextInput";
import { Panes } from "./Panes";

const nothing = () => undefined;

function Sample({ begin = "limits" }: { begin?: string | undefined }) {
  const [value, setValue] = useState<string | undefined>(begin);
  const [names, setNames] = useState<Partial<Record<string, string>>>({ hash: "sha1" });
  return (
    <Panes
      label="Groups"
      value={value === "" ? undefined : value}
      onChange={setValue}
      instead={<p>What was found</p>}
      panes={["limits", "clients", "hash"].map((it) => ({
        value: it,
        label: `All of ${it}`,
        note: it,
        marks: it === "hash" ? ["1 changed"] : [],
        path: it,
        content: (
          <TextInput
            label={`Name of ${it}`}
            path={`${it}.name`}
            required
            value={names[it] ?? ""}
            onChange={(name) => {
              setNames({ ...names, [it]: name });
            }}
          />
        ),
      }))}
    />
  );
}

const tab = (name: RegExp) => screen.getByRole("tab", { name });

test("the list says which one is seen and what each has, and the arrows go through it", async () => {
  render(<Sample />);
  expect(tab(/All of limits/)).toHaveAttribute("aria-selected", "true");
  expect(tab(/All of hash hash 1 changed/)).toHaveAttribute("aria-selected", "false");
  expect(screen.getByLabelText(/Name of limits/)).toBeVisible();
  expect(screen.queryByLabelText(/Name of hash/)).toBeNull();
  await userEvent.tab();
  expect(tab(/All of limits/)).toHaveFocus();
  await userEvent.keyboard("{ArrowUp}");
  expect(tab(/All of hash/)).toHaveFocus();
  // The arrows choose nothing.
  expect(tab(/All of limits/)).toHaveAttribute("aria-selected", "true");
  await userEvent.keyboard("{Enter}");
  expect(screen.getByLabelText(/Name of hash/)).toBeVisible();
  expect(screen.getByLabelText(/Name of limits/)).not.toBeVisible();
});

test("what is written in one stays, and the list says that something is wrong in it", async () => {
  render(<Sample begin="hash" />);
  await userEvent.clear(screen.getByLabelText(/Name of hash/));
  expect(screen.queryByText("1 thing to mend inside")).toBeNull();
  await userEvent.click(tab(/All of clients/));
  expect(await within(tab(/All of hash/)).findByText("1 thing to mend inside")).toBeVisible();
  await userEvent.click(tab(/All of hash/));
  expect(screen.getByLabelText(/Name of hash/)).toHaveValue("");
  expect(within(tab(/All of hash/)).queryByText("1 thing to mend inside")).toBeNull();
});

test("in a narrow place the list is a choice", async () => {
  render(<Sample />);
  await userEvent.selectOptions(
    screen.getByRole("combobox", { name: "Groups" }),
    "All of hash · 1 changed",
  );
  expect(screen.getByLabelText(/Name of hash/)).toBeVisible();
});

test("while none is chosen there is something else, and choosing one brings it back", async () => {
  render(<Sample begin="" />);
  expect(screen.getByText("What was found")).toBeInTheDocument();
  expect(screen.queryByRole("textbox")).toBeNull();
  await userEvent.click(tab(/All of limits/));
  expect(screen.queryByText("What was found")).toBeNull();
  expect(screen.getByLabelText(/Name of limits/)).toBeVisible();
});

test("going to a place of one that was never drawn chooses it, and leaves the focus there", async () => {
  render(
    <>
      <Sample />
      <GoTo path="hash.name" />
    </>,
  );
  await waitFor(() => {
    expect(screen.getByLabelText(/Name of hash/)).toHaveFocus();
  });
  expect(tab(/All of hash/)).toHaveAttribute("aria-selected", "true");
});

test("a place that is the whole of one leaves the focus on it", async () => {
  render(
    <>
      <Sample />
      <GoTo path="hash" />
    </>,
  );
  await waitFor(() => {
    expect(document.activeElement).toHaveAttribute("data-path", "hash");
  });
  expect(tab(/All of hash/)).toHaveAttribute("aria-selected", "true");
});

test("what the server finds wrong is said in the list, and takes to its control", async () => {
  const errors = [{ path: "clients.name", why: "is missing" as Sentence }];
  render(
    <Form submitLabel="Save" onSubmit={nothing} errors={errors}>
      <Sample />
    </Form>,
  );
  expect(within(tab(/All of clients/)).getByText("1 thing to mend inside")).toBeInTheDocument();
  await userEvent.click(screen.getByRole("button", { name: "clients.name" }));
  await waitFor(() => {
    expect(screen.getByLabelText(/Name of clients/)).toHaveFocus();
  });
  expect(tab(/All of clients/)).toHaveAttribute("aria-selected", "true");
});

test("a form that is sent says what is wrong in every part, and each of them takes to its own", async () => {
  render(
    <Form submitLabel="Save" onSubmit={nothing}>
      <Sample />
    </Form>,
  );
  // Both have been seen, and have nothing written.
  await userEvent.click(tab(/All of clients/));
  await userEvent.click(tab(/All of hash/));
  await userEvent.click(screen.getByRole("button", { name: "Save" }));
  expect(screen.getByRole("button", { name: "Name of clients" })).toBeInTheDocument();
  await userEvent.click(screen.getByRole("button", { name: "Name of limits" }));
  await waitFor(() => {
    expect(tab(/All of limits/)).toHaveAttribute("aria-selected", "true");
  });
  expect(screen.getByLabelText(/Name of limits/)).toBeVisible();
  expect(screen.getByLabelText(/Name of clients/)).not.toBeVisible();
});
