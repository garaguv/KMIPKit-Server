import { isBackwards } from "#lib/dates";
import { useFormats } from "#i18n";

import { useDraft } from "../draft";
import { Field, type FieldOptions } from "../Field/Field";
import field from "../Field/Field.module.css";
import { useTexts } from "../texts";

export interface DateTimeInputProps extends FieldOptions {
  /** As the contract writes an instant, in UTC: `2026-12-27T18:20:33Z`. `undefined` is that there is none. */
  value: string | undefined;
  onChange: (value: string | undefined) => void;
  /** The other end, of a range that ends here: this one is not before it. */
  from?: string | undefined;
  disabled?: boolean | undefined;
}

/** An instant as the browser takes it: in the time of whoever looks, and with no zone. */
function local(instant: string | undefined): string {
  const date = new Date(instant ?? NaN);
  if (Number.isNaN(date.getTime())) return "";
  return new Date(date.getTime() - date.getTimezoneOffset() * 60_000).toISOString().slice(0, 19);
}

/**
 * A date and an hour, with the calendar of the browser, which writes them in its own language and with no zone.
 * So what was chosen is said under it in the language of the page, with its zone.
 */
export function DateTimeInput({
  value,
  onChange,
  disabled = false,
  hint,
  from,
  ...options
}: DateTimeInputProps) {
  const t = useTexts();
  const { dateTime } = useFormats();
  const [draft, setDraft] = useDraft(value, local);
  const said =
    value === undefined || local(value) === "" ? undefined : t.dateTimeInput.is(dateTime(value));
  const about = [hint, said].filter((it) => it !== undefined);
  return (
    <Field
      {...options}
      error={isBackwards(from, value) ? t.dateTimeInput.before : options.error}
      hint={about.length === 0 ? undefined : about.join(" ")}
    >
      {(control) => (
        <input
          {...control}
          type="datetime-local"
          // With seconds, and with a year of four digits.
          step={1}
          max="9999-12-31T23:59:59"
          className={field.box}
          disabled={disabled}
          value={draft}
          onChange={(event) => {
            const text = event.target.value;
            const date = new Date(text);
            // Half written it is empty; a year of six digits is refused by the browser.
            const given =
              Number.isNaN(date.getTime()) || date.getFullYear() > 9999
                ? undefined
                : `${date.toISOString().slice(0, 19)}Z`;
            setDraft(text, given);
            if (given !== value) onChange(given);
          }}
        />
      )}
    </Field>
  );
}
