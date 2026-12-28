import { CheckboxGroup } from "../CheckboxGroup/CheckboxGroup";
import type { FieldOptions } from "../Field/Field";

export interface MaskInputProps extends Omit<FieldOptions, "required"> {
  /** The names of its bits, as the standard writes them: `masks` in the description of KMIP. */
  bits: readonly string[];
  /** The names of those that are set, joined as in a message: `Encrypt|Decrypt`. */
  value: string | undefined;
  /** `undefined` when none is left. */
  onChange: (value: string | undefined) => void;
  disabled?: boolean | undefined;
}

/** A mask of KMIP: what a key may be used for. */
export function MaskInput({ bits, value = "", onChange, ...options }: MaskInputProps) {
  return (
    <CheckboxGroup
      {...options}
      options={bits.map((bit) => ({ value: bit, label: bit }))}
      value={value === "" ? [] : value.split("|")}
      onChange={(set) => {
        onChange(set.length === 0 ? undefined : set.join("|"));
      }}
    />
  );
}
