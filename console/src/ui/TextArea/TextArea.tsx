import { classes } from "../classes";
import { Field, type FieldOptions } from "../Field/Field";
import field from "../Field/Field.module.css";
import { useTexts } from "../texts";
import { wrongIn } from "../TextInput/kinds";
import { readObject } from "./json";
import styles from "./TextArea.module.css";

export interface TextAreaProps extends FieldOptions {
  value: string;
  /** Takes what is written now, right or wrong. */
  onChange: (value: string) => void;
  /** How many lines are seen. Whoever writes can make it higher. */
  lines?: number | undefined;
  /** What is read letter by letter: a JSON, a PEM. */
  code?: boolean | undefined;
  /** It has to be a JSON object, and what is wrong with it is said. */
  json?: boolean | undefined;
  /** In UTF-8. */
  maxBytes?: number | undefined;
  disabled?: boolean | undefined;
}

/** A text of several lines. */
export function TextArea({
  value,
  onChange,
  lines = 5,
  json = false,
  code = json,
  maxBytes,
  disabled = false,
  ...options
}: TextAreaProps) {
  const t = useTexts();
  const wrong =
    json && value !== "" && readObject(value) === undefined
      ? t.textArea.json
      : wrongIn(value, { maxBytes }, t.textInput);
  return (
    <Field {...options} error={wrong ?? options.error} wide>
      {(control) => (
        <textarea
          {...control}
          rows={lines}
          autoComplete="off"
          autoCapitalize="none"
          spellCheck={false}
          className={classes(field.box, styles.area, code && styles.code)}
          disabled={disabled}
          value={value}
          onChange={(event) => {
            onChange(event.target.value);
          }}
        />
      )}
    </Field>
  );
}
