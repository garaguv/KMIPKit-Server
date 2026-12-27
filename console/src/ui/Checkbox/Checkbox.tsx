import { Field, type FieldOptions } from "../Field/Field";
import styles from "./Checkbox.module.css";

export interface CheckboxProps extends FieldOptions {
  checked: boolean;
  onChange: (checked: boolean) => void;
  disabled?: boolean | undefined;
}

/** Yes or no, that counts when its form is sent. What counts at once is a Switch. */
export function Checkbox({ checked, onChange, disabled = false, ...options }: CheckboxProps) {
  return (
    <Field {...options} beside>
      {(control) => (
        <input
          {...control}
          type="checkbox"
          className={styles.checkbox}
          disabled={disabled}
          checked={checked}
          onChange={(event) => {
            onChange(event.target.checked);
          }}
        />
      )}
    </Field>
  );
}
