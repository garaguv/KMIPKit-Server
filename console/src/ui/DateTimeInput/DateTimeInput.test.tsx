import { useState } from "react";
import { expect, test, vi } from "vitest";

import { language } from "#i18n";
import { act, fireEvent, render, screen } from "#test";

import { DateTimeInput } from "./DateTimeInput";

const onChange = vi.fn();
function Sample({ start }: { start?: string }) {
  const [value, setValue] = useState(start);
  return (
    <DateTimeInput
      label="Activation Date"
      value={value}
      onChange={(next) => {
        onChange(next);
        setValue(next);
      }}
    />
  );
}
/** The instant that a date and an hour are here, whatever the zone of the machine. */
const here = (text: string) => new Date(text).getTime();

test("it takes an instant in UTC and gives another, in the time of whoever looks", () => {
  render(<Sample start="2026-12-27T18:20:33Z" />);
  const box = screen.getByLabelText<HTMLInputElement>("Activation Date");
  expect(here(box.value)).toBe(Date.UTC(2026, 11, 27, 18, 20, 33));
  fireEvent.change(box, { target: { value: "2027-01-01T09:30" } });
  const [given] = onChange.mock.calls[0] as [string];
  expect(given).toMatch(/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/);
  expect(Date.parse(given)).toBe(here("2027-01-01T09:30"));
  fireEvent.change(box, { target: { value: "" } });
  expect(onChange).toHaveBeenLastCalledWith(undefined);
  expect(box).not.toHaveAccessibleDescription();
});

test("what was chosen is said with its zone, in the language of the page", () => {
  render(<Sample start="2026-12-27T18:20:33Z" />);
  const box = screen.getByLabelText("Activation Date");
  expect(box).toHaveAccessibleDescription(/^It is .*2026.*(GMT|UTC|[A-Z]{3,4})/);
  act(() => {
    language.choose("es");
  });
  expect(box).toHaveAccessibleDescription(/^Es el .*dic.*2026/);
});

test("what is not an instant is as if there was none", () => {
  render(<DateTimeInput label="Date" value="tomorrow" onChange={onChange} />);
  expect(screen.getByLabelText("Date")).toHaveValue("");
});

test("the end of a range that is before its beginning says so at its field", () => {
  const late = "2026-12-02T00:00:00Z";
  render(<DateTimeInput label="To" from={late} value="2026-12-01T00:00:00Z" onChange={vi.fn()} />);
  expect(screen.getByLabelText("To")).toBeInvalid();
  expect(screen.getByText(/^It is before the other end/)).toBeInTheDocument();
});
