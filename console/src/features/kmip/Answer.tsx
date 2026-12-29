import { type ReactNode, useState } from "react";

import { fromHex, isReadable, toBase64, toText } from "#lib/bytes";
import { kmipSecrets, kmipText, type KmipValue } from "#lib/kmip";
import { useFormats } from "#i18n";
import type { KmipAnswer, Schemas } from "#api";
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
  KeyMark,
  KeyValueList,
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
  /** What is known of the objects that it names. */
  objects?: readonly Known[] | undefined;
  /** What can be done with it now. */
  actions?: ReactNode;
  /** The whole of it is seen at once: when nobody said in words what it has. */
  whole?: boolean | undefined;
}

/** An object that is known besides by its identifier. */
type Known = Pick<Schemas["ObjectSummary"], "id" | "names" | "state">;

/** What makes no object of those that the console shows: a user, a group and a credential are of their client. */
const ofTheClient = new Set(["CreateCredential", "CreateGroup", "CreateUser"]);

/** What an operation answered, as a person reads it, and whole. */
export function Answer({
  description,
  operation,
  answer,
  title,
  words,
  objects = [],
  actions,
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
      isObject: form.type === "Identifier",
      label,
      value: <Value {...{ tag, label, operation, value, objects }} type={form.type} />,
    };
  });
  // What it gave goes before with which key: nobody came for that.
  if (!whole) read.sort((a, b) => Number(a.isObject) - Number(b.isObject));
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
        {read.length > 0 && <KeyValueList items={read} aside={!whole} />}
        {actions !== undefined && <Inline>{actions}</Inline>}
        {whole ? tree : <Disclosure title={t.answer.whole}>{tree}</Disclosure>}
      </Stack>
    </Arrival>
  );
}

interface ValueProps {
  tag: string;
  label: string;
  operation: string;
  type: string;
  value: KmipValue;
  objects: readonly Known[];
}

function Value({ tag, label, operation, type, value, objects }: ValueProps) {
  if (type === "ByteString" && typeof value === "string")
    return <Bytes label={label} file={`${tag}.bin`} hexadecimal={value} />;
  if (type !== "Identifier") return <Code>{kmipText(value)}</Code>;
  return (
    <Stack gap="tiny">
      {(Array.isArray(value) ? (value as readonly KmipValue[]) : [value])
        .map(kmipText)
        .map((id) =>
          ofTheClient.has(operation) ? (
            <Identifier key={id}>{id}</Identifier>
          ) : (
            <AnObject key={id} id={id} known={objects.find((it) => it.id === id)} />
          ),
        )}
    </Stack>
  );
}

function AnObject({ id, known }: { id: string; known: Known | undefined }) {
  const name = known?.names.join(", ") ?? "";
  return (
    <Inline>
      <KeyMark identifier={id} state={known?.state ?? ""} />
      {name !== "" && <Text inline>{name}</Text>}
      <Identifier to={`/objects/${encodeURIComponent(id)}`}>{id}</Identifier>
    </Inline>
  );
}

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
