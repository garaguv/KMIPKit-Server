import { useState } from "react";

import { sha256, toHex } from "#lib/bytes";
import { type PemBlock, readPem, serialNumberOf } from "#lib/pem";
import { useFormats } from "#i18n";

import { Button } from "../Button/Button";
import { Code } from "../Code/Code";
import type { FieldOptions } from "../Field/Field";
import { FieldGroup } from "../Field/FieldGroup";
import { useFocusKept } from "../focus";
import { useForgotten } from "../forgotten";
import { Identifier } from "../Identifier/Identifier";
import { KeyValueList } from "../KeyValueList/KeyValueList";
import { useLatest } from "../latest";
import { TextArea } from "../TextArea/TextArea";
import { useTexts } from "../texts";
import { FileButton } from "./FileButton";

/** What a PEM has, for who asked for it. */
export interface Pem {
  /** `CERTIFICATE`, `PRIVATE KEY`, `PUBLIC KEY`… A certificate in a file with no PEM is a `CERTIFICATE` too. */
  kind: string;
  /** Its bytes in hexadecimal, as a `ByteString` of KMIP: they are a DER. */
  bytes: string;
  /** Only of a certificate: what `certificate_sha256` and the `serial_number` of the configuration take. */
  certificate?: { sha256: string; serialNumber: string };
}

export interface PemInputProps extends FieldOptions {
  value: Pem | undefined;
  onChange: (value: Pem | undefined) => void;
  /** What it may be: `["CERTIFICATE"]`. Anything else is passed over, and is not kept. Without it, all is good. */
  accept?: readonly string[] | undefined;
}

async function pemOf({ kind, der }: PemBlock): Promise<Pem> {
  const bytes = toHex(der);
  const serialNumber = kind === "CERTIFICATE" ? serialNumberOf(der) : undefined;
  if (serialNumber === undefined) return { kind, bytes };
  return {
    kind,
    bytes,
    certificate: { sha256: await sha256(der), serialNumber: toHex(serialNumber) },
  };
}

/**
 * A certificate or a key, from a file or from its text in PEM. The page reads it, and sends it nowhere. Once it
 * is read, what it is is said, and its text is not there any more.
 */
export function PemInput({ value, onChange, accept, required, ...group }: PemInputProps) {
  const t = useTexts();
  const { size } = useFormats();
  const [text, setText] = useState("");
  const [refused, setRefused] = useState<string>();
  const give = useLatest(onChange);
  useForgotten(() => {
    setText("");
    if (value?.kind.includes("PRIVATE") === true) onChange(undefined);
  });
  const shown = useFocusKept(value === undefined ? "asks" : "read");

  /** Takes what there is, if it is one thing and the one that is asked for. */
  async function take(blocks: readonly PemBlock[]) {
    const wanted = blocks.filter(({ kind }) => accept?.includes(kind) ?? true);
    const [block, another] = wanted;
    if (block === undefined) {
      const [other] = blocks;
      return other === undefined
        ? t.pemInput.none
        : t.pemInput.other(other.kind, accept?.join(", ") ?? "");
    }
    if (another !== undefined) return t.pemInput.several(wanted.length);
    const pem = await pemOf(block);
    if (block.kind === "CERTIFICATE" && pem.certificate === undefined)
      return t.pemInput.notCertificate;
    give(pem);
    return undefined;
  }

  if (value !== undefined) {
    const { certificate } = value;
    return (
      <FieldGroup {...group} ref={shown} required={required}>
        <KeyValueList
          items={[
            { label: t.pemInput.what, value: <Code>{value.kind}</Code> },
            ...(certificate === undefined
              ? [{ label: t.pemInput.size, value: size(value.bytes.length / 2) }]
              : [
                  {
                    label: t.pemInput.sha256,
                    value: <Identifier>{certificate.sha256}</Identifier>,
                  },
                  {
                    label: t.pemInput.serialNumber,
                    value: <Identifier>{certificate.serialNumber}</Identifier>,
                  },
                ]),
          ]}
        />
        <Button
          label={t.pemInput.another}
          size="small"
          onPress={() => {
            onChange(undefined);
          }}
        />
      </FieldGroup>
    );
  }
  // Of what may be left out, it does not stop the form.
  const isBeside = refused !== undefined && required !== true;
  return (
    <FieldGroup {...group} ref={shown} required={required} error={isBeside ? refused : group.error}>
      <TextArea
        label={t.pemInput.text}
        // What is still here was not read. One thing is said: why the last that was given is not taken.
        error={isBeside ? undefined : (refused ?? (text === "" ? undefined : t.pemInput.none))}
        required={required}
        code
        value={text}
        onChange={(written) => {
          const blocks = readPem(written);
          // What is another thing goes away too: it may be a private key.
          setText(blocks.length === 0 ? written : "");
          setRefused(undefined);
          if (blocks.length > 0) void take(blocks).then(setRefused);
        }}
      />
      <FileButton
        label={t.pemInput.open}
        onOpen={async (bytes) => {
          const blocks = readPem(new TextDecoder().decode(bytes));
          const certificate = blocks.length === 0 && serialNumberOf(bytes) !== undefined;
          return take(certificate ? [{ kind: "CERTIFICATE", der: bytes }] : blocks);
        }}
      />
    </FieldGroup>
  );
}
