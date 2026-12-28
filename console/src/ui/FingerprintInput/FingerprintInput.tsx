import { sha256 } from "#lib/bytes";
import { readPem } from "#lib/pem";

import type { FieldOptions } from "../Field/Field";
import field from "../Field/Field.module.css";
import { useLatest } from "../latest";
import { FileButton } from "../PemInput/FileButton";
import { useTexts } from "../texts";
import { TextInput } from "../TextInput/TextInput";

export interface FingerprintInputProps extends FieldOptions {
  /** A SHA-256: 64 hexadecimal digits, with or without `:`. */
  value: string;
  onChange: (value: string) => void;
  disabled?: boolean | undefined;
}

/**
 * The SHA-256 of a certificate or of a file. It is written, or made here from the file: of a certificate in PEM it
 * is that of the certificate and not that of its text, which is what the server looks at.
 */
export function FingerprintInput({ value, onChange, disabled, ...options }: FingerprintInputProps) {
  const t = useTexts();
  const give = useLatest(onChange);

  async function of(bytes: Uint8Array<ArrayBuffer>) {
    const certificates = readPem(new TextDecoder().decode(bytes)).filter(
      ({ kind }) => kind === "CERTIFICATE",
    );
    if (certificates.length > 1) return t.pemInput.several(certificates.length);
    give(await sha256(certificates[0]?.der ?? bytes));
    return undefined;
  }

  return (
    <div className={field.whole}>
      <TextInput
        {...options}
        kind="sha256"
        disabled={disabled}
        value={value}
        onChange={(text) => {
          onChange(text);
          // The text of a certificate, pasted: the browser makes one line of it.
          if (readPem(text).length === 1) void of(new TextEncoder().encode(text));
        }}
      />
      <FileButton label={t.fingerprintInput.open} disabled={disabled} onOpen={of} />
    </div>
  );
}
