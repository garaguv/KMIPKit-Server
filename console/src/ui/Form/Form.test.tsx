import { expect, test, vi } from "vitest";

import { render, screen, userEvent } from "#test";

import { TextInput } from "../TextInput/TextInput";
import { Form } from "./Form";

test("Enter in a control sends it, once while it is pending", async () => {
  let done: () => void = () => undefined;
  const onSubmit = vi.fn(() => new Promise<void>((resolve) => (done = resolve)));
  render(
    <Form submitLabel="Save" onSubmit={onSubmit}>
      <TextInput label="Name" value="ana" onChange={() => undefined} />
    </Form>,
  );
  await userEvent.tab();
  await userEvent.keyboard("{Enter}{Enter}");
  const button = screen.getByRole("button", { name: "Save" });
  expect(button).toHaveAttribute("aria-disabled", "true");
  expect(onSubmit).toHaveBeenCalledOnce();
  done();
  await vi.waitFor(() => {
    expect(button).not.toHaveAttribute("aria-disabled");
  });
});

test("why it failed is announced, and it is gone when it is sent again", async () => {
  const onSubmit = vi.fn<() => Promise<void>>().mockRejectedValueOnce(new Error("It has no port."));
  render(<Form submitLabel="Save" onSubmit={onSubmit} />);
  await userEvent.click(screen.getByRole("button"));
  expect(await screen.findByRole("alert")).toHaveTextContent("It has no port.");
  onSubmit.mockResolvedValue();
  await userEvent.click(screen.getByRole("button"));
  await vi.waitFor(() => {
    expect(screen.queryByRole("alert")).toBeNull();
  });
});

test("the browser does not send it without what is required", async () => {
  const onSubmit = vi.fn();
  render(
    <Form submitLabel="Save" onSubmit={onSubmit}>
      <TextInput label="Name" required value="" onChange={() => undefined} />
    </Form>,
  );
  await userEvent.click(screen.getByRole("button"));
  expect(onSubmit).not.toHaveBeenCalled();
});
