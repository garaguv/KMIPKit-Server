import { useState } from "react";
import { expect, test, vi } from "vitest";

import { language } from "#i18n";
import { act, render, screen, userEvent } from "#test";

import { NumberInput, type NumberInputProps } from "./NumberInput";
import { inUnits } from "./units";

const onChange = vi.fn();

function Sample({ start, ...props }: Partial<NumberInputProps> & { start?: number }) {
  const [value, setValue] = useState(start);
  return (
    <NumberInput
      label="Wait"
      {...props}
      value={value}
      onChange={(next) => {
        onChange(next);
        setValue(next);
      }}
    />
  );
}
const box = () => screen.getByRole("textbox", { name: "Wait" });

test("a number is written in the largest unit in which it is whole", () => {
  expect(inUnits(900, "duration")).toEqual({ count: 15, unit: "minute" });
  expect(inUnits(90, "duration")).toEqual({ count: 90, unit: "second" });
  expect(inUnits(86_400, "duration")).toEqual({ count: 1, unit: "day" });
  expect(inUnits(1_048_576, "size")).toEqual({ count: 1, unit: "mebibyte" });
  expect(inUnits(1_000_000, "size")).toEqual({ count: 1_000_000, unit: "byte" });
  expect(inUnits(0, "size")).toEqual({ count: 0, unit: "byte" });
});

test("it gives a number, and nothing when it is emptied", async () => {
  render(<Sample start={5} />);
  await userEvent.tab();
  expect(box()).toHaveFocus();
  await userEvent.keyboard("{Backspace}");
  await userEvent.keyboard("42");
  expect(onChange.mock.calls).toEqual([[undefined], [4], [42]]);
});

test("a length of time is given in seconds, whatever its unit", async () => {
  render(<Sample kind="duration" start={900} />);
  const unit = screen.getByRole("combobox", { name: "Unit of: Wait" });
  expect(box()).toHaveValue("15");
  expect(unit).toHaveDisplayValue("minutes");
  await userEvent.selectOptions(unit, "hours");
  expect(onChange).toHaveBeenLastCalledWith(54_000);
  await userEvent.clear(box());
  await userEvent.type(box(), "120");
  // It stays as it was written, and does not become 5 days.
  expect(box()).toHaveValue("120");
  expect(unit).toHaveDisplayValue("hours");
  expect(onChange).toHaveBeenLastCalledWith(432_000);
});

test("what is wrong is said in words, is not given, and stops the form", async () => {
  render(<Sample kind="size" minimum={1} maximum={1024 ** 2} start={1024} />);
  expect(box()).toHaveAccessibleDescription("From 1 byte to 1 MiB.");
  await userEvent.type(box(), "x");
  expect(box()).toHaveAccessibleDescription(/Only digits/);
  expect(box()).toBeInvalid();
  await userEvent.type(box(), "{Backspace}000");
  expect(box()).toHaveValue("1000");
  expect(box()).toBeValid();
  onChange.mockClear();
  await userEvent.type(box(), "0");
  expect(box()).toHaveAccessibleDescription("From 1 byte to 1 MiB. From 1 byte to 1 MiB.");
  expect((box() as HTMLInputElement).validity.customError).toBe(true);
  expect(onChange).not.toHaveBeenCalled();
});

test("what is changed from outside is written again, over what was wrong", async () => {
  const { rerender } = render(<NumberInput label="Wait" value={60} onChange={onChange} />);
  await userEvent.type(box(), "x");
  expect(box()).toHaveValue("60x");
  rerender(<NumberInput label="Wait" value={undefined} onChange={onChange} />);
  expect(box()).toHaveValue("");
  expect(box()).toBeValid();
});

test("it says its limits, what holds when it is empty, and what it counts, in the language of the page", () => {
  render(<Sample kind="duration" minimum={1} maximum={null} otherwise={900} unit="…" />);
  expect(box()).toHaveAccessibleDescription("… At least 1 second. If it is empty, 15 minutes.");
  act(() => {
    language.choose("es");
  });
  expect(box()).toHaveAccessibleDescription("… Como mínimo, 1 segundo. Si está vacío, 15 minutos.");
});
