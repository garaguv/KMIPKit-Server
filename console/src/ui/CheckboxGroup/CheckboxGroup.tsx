import { Checkbox } from "../Checkbox/Checkbox";
import type { FieldOptions } from "../Field/Field";
import { FieldGroup } from "../Field/FieldGroup";
import { Text } from "../Text/Text";
import { useTexts } from "../texts";
import styles from "./CheckboxGroup.module.css";

export interface CheckboxGroupProps<Value extends string> extends Omit<FieldOptions, "required"> {
  options: readonly { value: Value; label: string; hint?: string | undefined }[];
  value: readonly Value[];
  /** Those there were stay in their order, and the new one goes at the end. */
  onChange: (value: Value[]) => void;
  disabled?: boolean | undefined;
}

/** Some of those that are known, when their order means nothing. With an order it is an ItemList. */
export function CheckboxGroup<Value extends string>({
  options,
  value,
  onChange,
  disabled,
  unfinished,
  ...group
}: CheckboxGroupProps<Value>) {
  const t = useTexts();
  // What is there and nobody foresaw is seen, and is not lost.
  const unknown = value.filter((it) => !options.some((option) => option.value === it));
  const all = [...options, ...unknown.map((it) => ({ value: it, label: it, hint: undefined }))];
  return (
    <FieldGroup {...group}>
      <Text size="small" muted>
        {t.checkboxGroup.chosen(value.length, all.length)}
      </Text>
      <div className={styles.options}>
        {all.map((option, at) => (
          <Checkbox
            key={option.value}
            label={option.label}
            hint={option.hint}
            disabled={disabled}
            // The browser says it at the first: a group is no control.
            unfinished={at === 0 ? unfinished : undefined}
            checked={value.includes(option.value)}
            onChange={(checked) => {
              onChange(
                checked ? [...value, option.value] : value.filter((it) => it !== option.value),
              );
            }}
          />
        ))}
      </div>
    </FieldGroup>
  );
}
