import { type ReactNode, useId } from "react";

import checkbox from "../Checkbox/Checkbox.module.css";
import { Field, type FieldOptions } from "../Field/Field";
import field from "../Field/Field.module.css";
import { FieldGroup } from "../Field/FieldGroup";

export interface RadioOption<Value extends string> {
  value: Value;
  label: string;
  /** What is drawn before its label: the KeyMark, when what is chosen is an object. */
  mark?: ReactNode;
  /** What it means to choose it. */
  hint?: string | undefined;
  /** What it needs, which is there only when it is the one chosen. */
  children?: ReactNode;
}

export interface RadioGroupProps<Value extends string> extends FieldOptions {
  options: readonly RadioOption<Value>[];
  /** `undefined` is that none is chosen yet. */
  value: Value | undefined;
  onChange: (value: Value) => void;
  disabled?: boolean | undefined;
}

/** One of a few, when each has to be explained or needs fields of its own. The rest is a Select. */
export function RadioGroup<Value extends string>({
  options,
  value,
  onChange,
  disabled = false,
  required = false,
  ...group
}: RadioGroupProps<Value>) {
  const name = useId();
  const inside = options.find((it) => it.value === value)?.children !== undefined;
  return (
    <FieldGroup {...group} required={required} choice onlyHere={inside}>
      {options.map(({ value: own, label, mark, hint, children }) => (
        <div key={own} className={field.whole}>
          <Field label={label} mark={mark} hint={hint} beside>
            {(control) => (
              <input
                {...control}
                type="radio"
                name={name}
                className={checkbox.checkbox}
                required={required}
                disabled={disabled}
                checked={own === value}
                onChange={() => {
                  onChange(own);
                }}
              />
            )}
          </Field>
          {own === value && children !== undefined && (
            <div role="group" aria-label={label} className={field.inside}>
              {children}
            </div>
          )}
        </div>
      ))}
    </FieldGroup>
  );
}
