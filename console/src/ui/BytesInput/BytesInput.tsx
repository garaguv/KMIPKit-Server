import { fromBase64, fromHex, isReadable, toHex, toText } from "#lib/bytes";
import { useFormats } from "#i18n";

import { useDraft } from "../draft";
import type { FieldOptions } from "../Field/Field";
import { FieldGroup } from "../Field/FieldGroup";
import { Select } from "../Select/Select";
import { Text } from "../Text/Text";
import { TextArea } from "../TextArea/TextArea";
import { useTexts } from "../texts";
import { TextInput } from "../TextInput/TextInput";

/** How bytes are written by a person. */
export type BytesForm = "text" | "hexadecimal" | "base64";

const read = {
  text: (text: string) => new TextEncoder().encode(text),
  hexadecimal: fromHex,
  base64: fromBase64,
};
const forms = ["text", "hexadecimal", "base64"] as const;

export interface BytesInputProps extends FieldOptions {
  /** In hexadecimal, as a `ByteString` of KMIP goes in the JSON. `undefined` is that nothing is written. */
  value: string | undefined;
  /** What is wrong is not given. */
  onChange: (value: string | undefined) => void;
  /** How it is written if nobody says another thing. */
  form?: BytesForm | undefined;
  /** It may be a secret: what is written is not seen, and goes in one line. */
  secret?: boolean | undefined;
  disabled?: boolean | undefined;
}

/** Bytes: a text to encrypt, a signature, a key. A person writes a text, hexadecimal or Base64. */
export function BytesInput({
  value,
  onChange,
  form = "text",
  secret = false,
  disabled,
  required,
  ...group
}: BytesInputProps) {
  const t = useTexts();
  const { size } = useFormats();
  const [draft, setDraft] = useDraft(value, (it): { form: BytesForm; text: string } => {
    if (it === undefined) return { form, text: "" };
    // What is expected to be a text and is one is read as it.
    const text = form === "text" ? toText(fromHex(it) ?? new Uint8Array()) : undefined;
    return isReadable(text) ? { form, text } : { form: "hexadecimal", text: it };
  });
  const bytes = read[draft.form](draft.text);
  const error = bytes === undefined ? t.bytesInput.wrong[draft.form] : undefined;

  function write(text: string, as: BytesForm) {
    const written = read[as](text);
    const given = written === undefined ? value : written.length === 0 ? undefined : toHex(written);
    setDraft({ form: as, text }, given);
    if (given !== value) onChange(given);
  }

  const control = {
    label: t.bytesInput.written(t.bytesInput.forms[draft.form]),
    labelHidden: true,
    required,
    disabled,
    error,
    value: draft.text,
    onChange: (text: string) => {
      write(text, draft.form);
    },
  };
  return (
    <FieldGroup {...group} required={required}>
      <Select
        label={t.bytesInput.form}
        options={forms.map((it) => ({ value: it, label: t.bytesInput.forms[it] }))}
        disabled={disabled}
        value={draft.form}
        onChange={(as) => {
          write(draft.text, as);
        }}
      />
      {secret ? (
        <TextInput {...control} type="password" autoComplete="new-password" />
      ) : (
        <TextArea {...control} lines={3} code={draft.form !== "text"} />
      )}
      <Text size="small" muted>
        {size(bytes?.length ?? 0)}
      </Text>
    </FieldGroup>
  );
}
