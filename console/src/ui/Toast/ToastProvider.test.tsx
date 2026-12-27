import { afterEach, beforeEach, expect, test, vi } from "vitest";

import { act, fireEvent, renderAlone, screen } from "#test";

import { Button } from "../Button/Button";
import { type ToastText, useToast } from "./toast";
import { ToastProvider } from "./ToastProvider";

function Sample({ tone }: { tone: ToastText["tone"] }) {
  const toast = useToast();
  return (
    <Button
      label="Say it"
      onPress={() => {
        toast({ tone, title: "It ended." });
      }}
    />
  );
}
const say = (tone: ToastText["tone"]) => {
  renderAlone(
    <ToastProvider>
      <Sample tone={tone} />
    </ToastProvider>,
  );
  fireEvent.click(screen.getByRole("button", { name: "Say it" }));
};
const after = (seconds: number) => {
  act(() => {
    vi.advanceTimersByTime(seconds * 1000);
  });
};

beforeEach(() => {
  vi.useFakeTimers();
});
afterEach(() => {
  vi.useRealTimers();
});

test("it is said in a live region that was there before, and goes by itself", () => {
  say("success");
  expect(screen.getByRole("log", { name: "Messages" })).toHaveTextContent("It ended.");
  after(7);
  expect(screen.getByText("It ended.")).toBeInTheDocument();
  after(2);
  expect(screen.queryByText("It ended.")).toBeNull();
});

test("with the focus in it, it waits", () => {
  say("info");
  const close = screen.getByRole("button", { name: "Close" });
  close.focus();
  after(60);
  expect(screen.getByText("It ended.")).toBeInTheDocument();
  close.blur();
  after(9);
  expect(screen.queryByText("It ended.")).toBeNull();
});

test("a warning stays until it is closed", () => {
  say("warning");
  after(600);
  fireEvent.click(screen.getByRole("button", { name: "Close" }));
  expect(screen.queryByText("It ended.")).toBeNull();
});
