import { Field, type FieldOptions } from "../Field/Field";
import styles from "./Switch.module.css";

export interface SwitchProps extends FieldOptions {
  checked: boolean;
  onChange: (checked: boolean) => void;
  disabled?: boolean | undefined;
}

/** On or off, that counts at once. What waits for its form to be sent is a Checkbox. */
export function Switch({ checked, onChange, disabled = false, ...options }: SwitchProps) {
  return (
    <Field {...options} beside>
      {(control) => (
        <input
          {...control}
          type="checkbox"
          role="switch"
          className={styles.switch}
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
