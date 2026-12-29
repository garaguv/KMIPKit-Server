import { useId } from "react";

import { factorOf, inUnits, type NumberKind, type Unit, unitsOf } from "#lib/units";
import { useFormats } from "#i18n";

import { classes } from "../classes";
import { useDraft } from "../draft";
import { Field, type FieldOptions } from "../Field/Field";
import field from "../Field/Field.module.css";
import { useTexts } from "../texts";
import styles from "./NumberInput.module.css";

export interface NumberInputProps extends FieldOptions {
  /** `undefined` is that nothing is written. A `duration` is in seconds and a `size` in bytes. */
  value: number | undefined;
  /** Takes a whole number within the limits, or `undefined` when it is emptied. What is wrong is not given. */
  onChange: (value: number | undefined) => void;
  /** With a `duration` or a `size` a person chooses the unit: "15 minutes", "1 MiB". */
  kind?: NumberKind | undefined;
  /** The limits are said under the control. */
  minimum?: number | undefined;
  /** `null`, as in the contract, is that there is none. */
  maximum?: number | null | undefined;
  /** What holds when nothing is written. It is said under the control too. */
  otherwise?: number | undefined;
  /** What an `integer` counts, beside it: "bits". */
  unit?: string | undefined;
  /** It counts nothing: a port, a year. Its limits have no separator of thousands. */
  plain?: boolean | undefined;
  disabled?: boolean | undefined;
}

/** A whole number, a length of time or a size, in the unit that says it best. */
export function NumberInput({
  value,
  onChange,
  kind = "integer",
  minimum,
  maximum,
  otherwise,
  unit: suffix,
  plain = false,
  disabled = false,
  hint,
  ...options
}: NumberInputProps) {
  const t = useTexts();
  const { exact } = useFormats();
  const suffixId = useId();
  const units = unitsOf(kind);
  const [draft, setDraft] = useDraft(value, (it) => {
    if (it === undefined) return { text: "", unit: units[0] ?? "one" };
    const { count, unit } = inUnits(it, kind);
    return { text: String(count), unit };
  });

  const said = (it: number) => (plain ? String(it) : exact(it, kind));
  const limits =
    minimum !== undefined && typeof maximum === "number"
      ? t.numberInput.between(said(minimum), said(maximum))
      : minimum !== undefined
        ? t.numberInput.atLeast(said(minimum))
        : typeof maximum === "number"
          ? t.numberInput.atMost(said(maximum))
          : undefined;

  /** The number that is written, or what is wrong with it. */
  function read(text: string, unit: Unit): number | undefined | { wrong: string } {
    if (text === "") return undefined;
    const number = Number(text) * factorOf(kind, unit);
    if (!/^-?\d+$/.test(text)) return { wrong: t.numberInput.digits };
    if (!Number.isSafeInteger(number)) return { wrong: t.numberInput.tooLarge };
    const outside = number < (minimum ?? -Infinity) || number > (maximum ?? Infinity);
    return outside ? { wrong: limits ?? "" } : number;
  }

  function write(text: string, unit: Unit) {
    const number = read(text, unit);
    const given = typeof number === "object" ? value : number;
    setDraft({ text, unit }, given);
    if (given !== value) onChange(given);
  }

  const now = read(draft.text, draft.unit);
  const about = [
    hint,
    limits,
    otherwise === undefined ? undefined : t.numberInput.otherwise(said(otherwise)),
  ].filter((it) => it !== undefined);
  return (
    <Field
      {...options}
      hint={about.length === 0 ? undefined : about.join(" ")}
      error={typeof now === "object" ? now.wrong : options.error}
    >
      {({ "aria-describedby": describedBy, ...control }) => (
        <div className={field.line}>
          <input
            {...control}
            type="text"
            inputMode="numeric"
            autoComplete="off"
            aria-describedby={
              suffix === undefined ? describedBy : `${suffixId} ${describedBy ?? ""}`
            }
            className={classes(field.box, styles.number)}
            disabled={disabled}
            value={draft.text}
            onChange={(event) => {
              write(event.target.value.trim(), draft.unit);
            }}
          />
          {units.length > 1 && (
            <select
              aria-label={t.numberInput.unitOf(options.label)}
              className={classes(field.box, field.narrow)}
              disabled={disabled}
              value={draft.unit}
              onChange={(event) => {
                const unit = units.find((it) => it === event.target.value);
                if (unit !== undefined) write(draft.text, unit);
              }}
            >
              {units.map((unit) => (
                <option key={unit} value={unit}>
                  {t.numberInput.units[unit]}
                </option>
              ))}
            </select>
          )}
          {suffix !== undefined && <span id={suffixId}>{suffix}</span>}
        </div>
      )}
    </Field>
  );
}
