import { expect, test, vi } from "vitest";

import type { Sentence } from "#lib/sentence";
import { render, screen, userEvent, waitFor } from "#test";

import { FormContext } from "../Form/findings";
import { TextInput } from "../TextInput/TextInput";
import { Disclosure } from "./Disclosure";

const nothing = () => undefined;

test("what is inside is drawn when it is opened, and is kept when it is closed", async () => {
  render(
    <Disclosure title="Limits" description="How much a client may take.">
      <TextInput label="Name" required value="" onChange={nothing} />
    </Disclosure>,
  );
  const head = screen.getByText("Limits");
  expect(screen.getByText("How much a client may take.")).toBeInTheDocument();
  expect(screen.queryByLabelText(/Name/)).toBeNull();
  await userEvent.click(head);
  expect(await screen.findByLabelText(/Name/)).toBeVisible();
  // While it is open what is wrong is seen in its place.
  expect(screen.queryByText("1 thing to mend inside")).toBeNull();
  await userEvent.click(head);
  expect(await screen.findByText("1 thing to mend inside")).toBeVisible();
  expect(screen.getByLabelText(/Name/)).not.toBeVisible();
});

test("its head says what the server found inside, and what is of the whole is said at the beginning", () => {
  const errors = [
    { path: "clients[1]", why: "has no certificate" as Sentence },
    { path: "clients[1].name", why: "is missing" as Sentence },
    { path: "clients[10].name", why: "is another client" as Sentence },
  ];
  render(
    <FormContext value={{ errors, forget: nothing, ask: nothing }}>
      <Disclosure title="reports" path="clients[1]">
        <TextInput label="Name" path="clients[1].name" value="" onChange={nothing} />
      </Disclosure>
    </FormContext>,
  );
  expect(screen.getByText("2 things to mend inside")).toBeVisible();
  // They are drawn though it is closed, so that one can go to them.
  expect(screen.getByText("has no certificate")).toBeInTheDocument();
  expect(screen.getAllByText("is missing")).toHaveLength(1);
});

test("it says when it is opened, and not that something inside of it was", async () => {
  const onOpen = vi.fn();
  render(
    <Disclosure title="Limits" onOpen={onOpen}>
      <Disclosure title="Tickets">
        <TextInput label="Name" value="" onChange={nothing} />
      </Disclosure>
    </Disclosure>,
  );
  await userEvent.click(screen.getByText("Limits"));
  await userEvent.click(await screen.findByText("Tickets"));
  expect(await screen.findByLabelText("Name")).toBeVisible();
  expect(onOpen).toHaveBeenCalledOnce();
  await userEvent.click(screen.getByText("Limits"));
  await waitFor(() => {
    expect(screen.getByText("Tickets")).not.toBeVisible();
  });
  expect(onOpen).toHaveBeenCalledOnce();
});
