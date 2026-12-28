import { expect, test, vi } from "vitest";

import type { Sentence } from "#lib/sentence";
import { render, screen, userEvent } from "#test";

import { FormContext } from "../Form/findings";
import { TextInput } from "../TextInput/TextInput";
import { Switch } from "./Switch";

test("it is a switch, and the space bar turns it", async () => {
  const onChange = vi.fn();
  render(<Switch label="Only what differs" checked onChange={onChange} />);
  const control = screen.getByRole("switch", { name: "Only what differs" });
  expect(control).toBeChecked();
  await userEvent.tab();
  expect(control).toHaveFocus();
  await userEvent.keyboard(" ");
  expect(onChange).toHaveBeenCalledWith(false);
});

test("what it needs is there only while it is on, under its name", () => {
  const nothing = () => undefined;
  const { rerender } = render(
    <Switch label="HTTPS" checked onChange={nothing}>
      <input aria-label="Address" />
    </Switch>,
  );
  expect(screen.getByRole("group", { name: "HTTPS" })).toContainElement(
    screen.getByRole("textbox", { name: "Address" }),
  );
  rerender(
    <Switch label="HTTPS" checked={false} onChange={nothing}>
      <input aria-label="Address" />
    </Switch>,
  );
  expect(screen.queryByRole("textbox")).toBeNull();
});

test("what the server says of something inside is said there, and not twice", () => {
  const nothing = () => undefined;
  const errors = [
    { path: "listen.https", why: "is of another plugin" as Sentence },
    { path: "listen.https.address", why: "is taken" as Sentence },
  ];
  const draw = (checked: boolean) => (
    <FormContext value={{ errors, forget: nothing, ask: nothing }}>
      <Switch label="HTTPS" path="listen.https" checked={checked} onChange={nothing}>
        <TextInput label="Address" path="listen.https.address" value="" onChange={nothing} />
      </Switch>
    </FormContext>
  );
  const { rerender } = render(draw(true));
  expect(screen.getByRole("switch")).toHaveAccessibleDescription("is of another plugin");
  expect(screen.getByRole("textbox")).toHaveAccessibleDescription("is taken");
  // Nobody draws what is inside, and it has to be said somewhere.
  rerender(draw(false));
  expect(screen.getByRole("switch")).toHaveAccessibleDescription(
    "is of another plugin .address: is taken",
  );
});
