import { Field, type FieldOptions } from "../Field/Field";
import field from "../Field/Field.module.css";

export interface SelectOption<Value extends string> {
  value: Value;
  label: string;
}

export interface SelectProps<Value extends string> extends FieldOptions {
  options: readonly SelectOption<Value>[];
  value: Value;
  onChange: (value: Value) => void;
  disabled?: boolean | undefined;
}

/** One of a few known values, with the list of the browser. */
export function Select<Value extends string>({
  options,
  value,
  onChange,
  disabled = false,
  ...rest
}: SelectProps<Value>) {
  return (
    <Field {...rest}>
      {(control) => (
        <select
          {...control}
          className={field.box}
          disabled={disabled}
          value={value}
          onChange={(event) => {
            const chosen = options.find((option) => option.value === event.target.value);
            if (chosen !== undefined) onChange(chosen.value);
          }}
        >
          {options.map((option) => (
            <option key={option.value} value={option.value}>
              {option.label}
            </option>
          ))}
        </select>
      )}
    </Field>
  );
}
