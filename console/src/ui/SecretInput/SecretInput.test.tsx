import { useState } from "react";
import { expect, test, vi } from "vitest";

import { render, screen, userEvent } from "#test";

import { Form } from "../Form/Form";
import { type FreeBlock, SecretInput, type SecretValue } from "./SecretInput";

const kept: SecretValue = { secret: "set", from: "clients[2].users[0].password_hash" };
const onSubmit = vi.fn();
const said = () => JSON.parse(screen.getByRole("status").textContent) as unknown;

function Password({ start }: { start?: SecretValue }) {
  const [value, setValue] = useState<SecretValue | string | undefined>(start);
  return (
    <Form submitLabel="Save" onSubmit={onSubmit}>
      <SecretInput
        label="Password"
        format="password_hash"
        required
        value={value}
        onChange={setValue}
      />
      <output>{JSON.stringify(value ?? null)}</output>
    </Form>
  );
}
const press = (name: string) => userEvent.click(screen.getByRole("button", { name }));

test("one that is set says where, and stays as it is unless another is given", async () => {
  render(<Password start={kept} />);
  expect(screen.getByText("Set, and not shown")).toBeInTheDocument();
  expect(screen.getByText(kept.from)).toBeInTheDocument();
  await press("Give another");
  expect(screen.getByLabelText(/^New password/)).toHaveFocus();
  // Half way nothing is sent: it would not be known which of the two it is.
  await press("Save");
  expect(onSubmit).not.toHaveBeenCalled();
  await press("Cancel");
  // The button is gone: the group has the focus, and says what it is.
  expect(screen.getByRole("group", { name: "Password" })).toHaveFocus();
  await press("Save");
  expect(onSubmit).toHaveBeenCalledOnce();
  expect(said()).toEqual(kept);
});

test("of a new password only the hash is given, and what was typed is not here any more", async () => {
  const { container } = render(<Password start={kept} />);
  await press("Give another");
  const [box, again] = [
    screen.getByLabelText(/^New password/),
    screen.getByLabelText(/^The same password again/),
  ];
  const take = screen.getByRole("button", { name: "Use this one" });
  expect(box).toHaveAttribute("type", "password");
  await userEvent.type(box, "short");
  expect(box).toHaveAccessibleDescription(/At least 8 characters. At least/);
  await userEvent.type(box, " no more");
  await userEvent.type(again, "short no mor");
  expect(again).toHaveAccessibleDescription("The two are not the same.");
  expect(take).toBeDisabled();
  await userEvent.type(again, "e");
  // It is right, and is not taken yet.
  await press("Save");
  expect(onSubmit).not.toHaveBeenCalled();
  expect((box as HTMLInputElement).validationMessage).toBe(
    'Press "Use this one" first, or empty it.',
  );
  await userEvent.click(take);
  expect(await screen.findByText("A new one, not saved yet", {}, { timeout: 5000 })).toBeVisible();
  expect(said()).toMatch(/^\$pbkdf2-sha256\$i=600000\$/);
  expect(container.innerHTML).not.toContain("short no more");
  expect(container.querySelector("input")).toBeNull();
  await press("Keep the one there was");
  expect(said()).toEqual(kept);
});

test("a hash that ends when nobody waits for it any more is of nobody", async () => {
  render(<Password start={kept} />);
  await press("Give another");
  await userEvent.type(screen.getByLabelText(/^New password/), "long enough");
  await userEvent.type(screen.getByLabelText(/^The same password again/), "long enough");
  const derive = vi.spyOn(crypto.subtle, "deriveBits");
  await press("Use this one");
  await press("Cancel");
  await vi.waitFor(() => {
    expect(derive).toHaveBeenCalledOnce();
  });
  await derive.mock.results[0]?.value;
  await new Promise((done) => setTimeout(done));
  expect(said()).toEqual(kept);
});

test("a block that nobody describes is given as JSON, and what it has is not seen again", async () => {
  function Block() {
    const [value, setValue] = useState<SecretValue | FreeBlock>();
    return (
      <>
        <SecretInput label="Settings" format="free" value={value} onChange={setValue} />
        <output>{JSON.stringify(value ?? null)}</output>
      </>
    );
  }
  render(<Block />);
  await userEvent.click(screen.getByRole("textbox", { name: "The settings, in JSON" }));
  await userEvent.paste('{ "pin": "1234" }');
  await press("Use this one");
  expect(said()).toEqual({ pin: "1234" });
  expect(screen.getByRole("group", { name: "Settings" })).not.toHaveTextContent("1234");
  expect(screen.queryByRole("textbox")).toBeNull();
});
