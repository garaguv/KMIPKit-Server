import { useState } from "react";

import { fromHex, toBase64, toText } from "#lib/bytes";
import { kmipSecrets, kmipText, type KmipValue } from "#lib/kmip";
import { useFormats } from "#i18n";
import type { KmipAnswer } from "#api";
import {
  Alert,
  Arrival,
  type BytesForm,
  Code,
  CopyButton,
  Disclosure,
  DownloadButton,
  Identifier,
  Inline,
  JsonTree,
  KeyValueList,
  Link,
  Select,
  Stack,
  Text,
} from "#ui";

import type { Description } from "./KmipPage";
import { useTexts } from "./texts";

export interface AnswerProps {
  description: Description;
  operation: string;
  answer: KmipAnswer;
  /** What was done: "The key is made". */
  title: string;
  /** What a person calls each thing that it has, by its tag. */
  words?: Readonly<Record<string, string>> | undefined;
  /** What was made cannot be used until somebody activates it. */
  waits?: boolean | undefined;
  /** The whole of it is seen at once: when nobody said in words what it has. */
  whole?: boolean | undefined;
}

/** What makes no object of those that the console shows: a user, a group and a credential are of their client. */
const ofTheClient = new Set(["CreateCredential", "CreateGroup", "CreateUser"]);

/** What an operation answered, as a person reads it, and whole. */
export function Answer({
  description,
  operation,
  answer,
  title,
  words,
  waits = false,
  whole = false,
}: AnswerProps) {
  const t = useTexts();
  const { ValidityIndicator: validity } = answer.values;
  const fields = description.operations.find(({ name }) => name === operation)?.response ?? [];
  const read = fields.flatMap(({ tag, values: [form] }) => {
    const value = tag === null ? undefined : answer.values[tag];
    if (tag === null || form === undefined || value === undefined || form.type === "Structure")
      return [];
    const word = words?.[tag];
    const label = word === undefined ? tag : t.answer.named(word, tag);
    return {
      key: tag,
      label,
      value: <Value {...{ tag, label, operation, value }} type={form.type} />,
    };
  });
  const tree = (
    <JsonTree label={t.answer.whole} value={answer.payload} secrets={kmipSecrets(description)} />
  );
  // An operation that verifies is done also when what it looks at is wrong.
  const { tone, said } =
    validity === undefined || validity === "Valid"
      ? ({ tone: "success", said: title } as const)
      : validity === "Invalid"
        ? ({ tone: "danger", said: t.answer.invalid } as const)
        : ({ tone: "warning", said: t.answer.unknown } as const);
  return (
    <Arrival label={said}>
      <Stack>
        <Alert tone={tone} title={said} announce />
        {read.length > 0 && <KeyValueList items={read} />}
        {waits && <Waits answer={answer} words={words} />}
        {whole ? tree : <Disclosure title={t.answer.whole}>{tree}</Disclosure>}
      </Stack>
    </Arrival>
  );
}

/** What was made is Pre-Active, as KMIP makes it: where it is activated. */
function Waits({ answer, words }: Pick<AnswerProps, "answer" | "words">) {
  const t = useTexts();
  const made = Object.entries(answer.values).filter(([tag]) => tag.endsWith("UniqueIdentifier"));
  return (
    <Alert
      tone="info"
      title={t.answer.waits.title}
      actions={
        <Inline gap="medium">
          {made.map(([tag, id]) => (
            <Link key={tag} to={`/objects/${encodeURIComponent(kmipText(id))}`}>
              {made.length === 1 ? t.answer.waits.go : (words?.[tag] ?? tag)}
            </Link>
          ))}
        </Inline>
      }
    >
      <Text>{t.answer.waits.why}</Text>
    </Alert>
  );
}

interface ValueProps {
  tag: string;
  label: string;
  operation: string;
  type: string;
  value: KmipValue;
}

function Value({ tag, label, operation, type, value }: ValueProps) {
  if (type === "ByteString" && typeof value === "string")
    return <Bytes label={label} file={`${tag}.bin`} hexadecimal={value} />;
  if (type !== "Identifier") return <Code>{kmipText(value)}</Code>;
  return (
    <Stack gap="tiny">
      {(Array.isArray(value) ? (value as readonly KmipValue[]) : [value])
        .map(kmipText)
        .map((id) => (
          <Identifier
            key={id}
            to={ofTheClient.has(operation) ? undefined : `/objects/${encodeURIComponent(id)}`}
          >
            {id}
          </Identifier>
        ))}
    </Stack>
  );
}

/** What a person reads: there is nothing in it that is not drawn, but the ends of the lines. */
const isReadable = (text: string | undefined) => text !== undefined && !/[^\P{C}\s]/u.test(text);

/** Some bytes: as the text that they are, or else in hexadecimal, and as whoever looks wants. */
function Bytes({ label, file, hexadecimal }: { label: string; file: string; hexadecimal: string }) {
  const t = useTexts();
  const { size } = useFormats();
  const bytes = fromHex(hexadecimal) ?? new Uint8Array();
  const text = toText(bytes);
  const [form, setForm] = useState<BytesForm>(isReadable(text) ? "text" : "hexadecimal");
  const written = {
    text: text ?? "",
    hexadecimal: hexadecimal.toLowerCase(),
    base64: toBase64(bytes),
  };
  const forms: BytesForm[] = [
    ...(isReadable(text) ? (["text"] as const) : []),
    "hexadecimal",
    "base64",
  ];
  return (
    <Stack gap="small">
      <Code block label={label}>
        {written[form]}
      </Code>
      <Inline>
        <Select
          label={t.bytes.as(label)}
          labelHidden
          options={forms.map((it) => ({ value: it, label: t.bytes.forms[it] }))}
          value={form}
          onChange={setForm}
        />
        <CopyButton label={t.bytes.copy(label)} text={written[form]} />
        <DownloadButton label={t.bytes.save} file={file} content={bytes} />
        <Text size="small" muted>
          {size(bytes.length)}
        </Text>
      </Inline>
    </Stack>
  );
}
