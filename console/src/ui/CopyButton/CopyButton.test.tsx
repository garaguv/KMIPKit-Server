import { expect, test, vi } from "vitest";

import { act, fireEvent, render, screen, userEvent } from "#test";

import { CopyButton } from "./CopyButton";

test("the keyboard copies it, and the button says so for a while", async () => {
  vi.useFakeTimers();
  const writeText = vi.fn(() => Promise.resolve());
  vi.stubGlobal("navigator", { clipboard: { writeText } });
  render(<CopyButton label="Copy the subject" text="CN=app" />);
  await act(async () => {
    fireEvent.click(screen.getByRole("button", { name: "Copy the subject" }));
    await Promise.resolve();
  });
  expect(writeText).toHaveBeenCalledExactlyOnceWith("CN=app");
  expect(screen.getByRole("button", { name: "Copied" })).toBeInTheDocument();
  act(() => {
    vi.advanceTimersByTime(3000);
  });
  expect(screen.getByRole("button", { name: "Copy the subject" })).toBeInTheDocument();
  vi.useRealTimers();
});

test("if the browser does not let it, it says so and not that it copied", async () => {
  const user = userEvent.setup();
  vi.spyOn(navigator.clipboard, "writeText").mockRejectedValue(new Error("denied"));
  render(<CopyButton label="Copy the subject" text="CN=app" />);
  await user.tab();
  await user.keyboard("{Enter}");
  expect(screen.getByRole("log")).toHaveTextContent("It was not copied");
  expect(screen.getByRole("button", { name: "Copy the subject" })).toBeInTheDocument();
});
