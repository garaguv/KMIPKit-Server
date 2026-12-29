import { afterEach, beforeEach, expect, test, vi } from "vitest";

import { language } from "#i18n";
import { act, render, screen } from "#test";

import { Moment } from "./Moment";

const at = "2026-12-27T18:20:32.904417Z";

beforeEach(() => {
  vi.useFakeTimers({ now: Date.parse("2026-12-27T18:23:33Z") });
});
afterEach(() => {
  vi.useRealTimers();
});

test("it has its date for a person and for a program, and how long ago it was", () => {
  render(<Moment at={at} />);
  const time = screen.getByRole("time");
  expect(time).toHaveAttribute("datetime", at);
  expect(time).toHaveTextContent(/Dec 27, 2026/);
  expect(screen.getByText("3 minutes ago")).toBeInTheDocument();
  act(() => {
    language.choose("es");
  });
  expect(time).toHaveTextContent(/27 dic 2026/);
  expect(screen.getByText("hace 3 minutos")).toBeInTheDocument();
});

test("how long ago goes on, and another moment looks at the clock again", () => {
  const { rerender } = render(<Moment at={at} />);
  act(() => {
    vi.advanceTimersByTime(120_000);
  });
  expect(screen.getByText("5 minutes ago")).toBeInTheDocument();
  vi.advanceTimersByTime(10_000);
  rerender(<Moment at={new Date().toISOString()} />);
  expect(screen.getByText("now")).toBeInTheDocument();
});

test("exact, it is as the server wrote it and can be copied", () => {
  render(<Moment at={at} exact />);
  expect(screen.getByText(at)).toBeInTheDocument();
  expect(screen.getByRole("button", { name: `Copy ${at}` })).toBeInTheDocument();
});

test("what is not a date is shown as it came", () => {
  render(<Moment at="unknown" />);
  expect(screen.getByText("unknown")).toBeInTheDocument();
  expect(screen.queryByRole("time")).toBeNull();
});

test("under the title of its day it is only its time, and the mouse shows it whole", () => {
  render(<Moment at={at} timeOnly />);
  const time = screen.getByRole("time");
  expect(time).toHaveTextContent(/^\d{1,2}:20:32/);
  expect(time).toHaveAttribute("title", at);
  expect(screen.queryByText(/ago/)).toBeNull();
});

test("in a row it is its day, and whole for who takes the focus to it", () => {
  render(<Moment at={at} dateOnly />);
  const day = screen.getByRole("button", { name: "Dec 27, 2026" });
  expect(day.closest("time")).toHaveAttribute("datetime", at);
  expect(day).toHaveAccessibleDescription(/Dec 27, 2026.*:20:32/);
  expect(screen.getByText("3 minutes ago")).toBeInTheDocument();
});
