import { useState } from "react";
import { useParams, useSearchParams } from "react-router";

import type { KmipValues } from "#lib/kmip";
import { useFailureText, useNamed } from "#i18n";
import { useObjects } from "#api";
import { BytesInput, Disclosure, Form, NumberInput, Select, Stack, TextInput } from "#ui";

import { Answer } from "./Answer";
import { Described, type Description, type Kmip, KmipPage, NoSuch, Tag } from "./KmipPage";
import { useTexts } from "./texts";
import { useOperation } from "./useOperation";
import { asksOf, small, type UseName } from "./uses";

/** Does something with a key on a small text: `/kmip/use/Encrypt`. `?object=` is the key that is chosen already. */
export function UseScreen() {
  const t = useTexts();
  const { operation } = useParams();
  const [search] = useSearchParams();
  const name = small.find((it) => it === operation);
  if (name === undefined)
    return (
      <KmipPage title={operation ?? ""} description={t.noUse.title} inside={[]}>
        {() => <NoSuch {...t.noUse} />}
      </KmipPage>
    );
  const { title, description } = t.use[name];
  return (
    <KmipPage title={title} description={description} inside={[]} operation={name}>
      {(kmip) => (
        <Described>
          {(it) => (
            <UseForm
              key={name}
              {...{ kmip, name }}
              description={it}
              object={search.get("object")}
            />
          )}
        </Described>
      )}
    </KmipPage>
  );
}

/** The words of an operation: some of it is in some of them alone. */
interface Words {
  submit: string;
  done: string;
  asks: Readonly<Record<string, { label: string; hint?: string }>>;
  answer: Readonly<Record<string, string>>;
}

interface UseFormProps {
  kmip: Kmip;
  description: Description;
  name: UseName;
  object: string | null;
}

function UseForm({ kmip, description, name, object }: UseFormProps) {
  const t = useTexts();
  const { ask, answer } = useOperation();
  const { key, asks, may, parameters } = asksOf(name);
  const words: Words = t.use[name];
  const [id, setId] = useState(object ?? "");
  const [length, setLength] = useState<number | undefined>(32);
  const [bytes, setBytes] = useState<Readonly<Record<string, string | undefined>>>({});
  const [how, setHow] = useState<Readonly<Record<string, string>>>(
    // With no key, nothing else says it.
    name === "Hash" ? { HashingAlgorithm: "SHA_256" } : {},
  );
  const said = Object.entries(how).filter(([, value]) => value !== "");

  const bytesOf = (tag: string, required: boolean) => (
    <BytesInput
      key={tag}
      label={words.asks[tag]?.label ?? tag}
      hint={words.asks[tag]?.hint}
      actions={<Tag name={tag} />}
      required={required}
      // What is to be protected is a text, and the rest comes from another operation.
      form={tag === "Data" && name !== "Decrypt" ? "text" : "hexadecimal"}
      value={bytes[tag]}
      onChange={(written) => {
        setBytes({ ...bytes, [tag]: written });
      }}
    />
  );
  const described = description.structures.CryptographicParameters ?? [];
  const parameterOf = (tag: string) => {
    const of = described.find((field) => field.tag === tag)?.values[0]?.of ?? "";
    const names = description.enumerations[of] ?? [];
    return (
      <Select
        key={tag}
        label={t.parameters.names[tag as keyof typeof t.parameters.names]}
        actions={<Tag name={tag} />}
        options={[
          ...(key === undefined ? [] : [{ value: "", label: t.parameters.notSaid }]),
          ...names.map((it) => ({ value: it, label: it })),
        ]}
        value={how[tag] ?? ""}
        onChange={(chosen) => {
          setHow({ ...how, [tag]: chosen });
        }}
      />
    );
  };

  return (
    <Stack>
      <Form
        submitLabel={words.submit}
        changed={Object.values(bytes).some((it) => it !== undefined)}
        onSubmit={async () => {
          const values: KmipValues = {
            ...(key !== undefined && { UniqueIdentifier: id.trim() }),
            ...(asks.includes("DataLength") && { DataLength: length }),
            ...(said.length > 0 && { CryptographicParameters: Object.fromEntries(said) }),
            ...bytes,
          };
          await ask(name, values);
          // What was sent is not kept. The key stays, for the next one.
          setBytes({});
        }}
      >
        {key !== undefined && <KeyInput {...{ kmip, id, setId }} of={key} />}
        {asks.map((tag) =>
          tag === "DataLength" ? (
            <NumberInput
              key={tag}
              label={words.asks[tag]?.label ?? tag}
              hint={words.asks[tag]?.hint}
              actions={<Tag name={tag} />}
              kind="size"
              required
              minimum={1}
              maximum={kmip.limits.random_bytes}
              value={length}
              onChange={setLength}
            />
          ) : (
            bytesOf(tag, true)
          ),
        )}
        {may.map((tag) => bytesOf(tag, false))}
        {key === undefined ? (
          parameters.map(parameterOf)
        ) : (
          <Disclosure title={t.parameters.title} description={t.parameters.description}>
            {parameters.map(parameterOf)}
          </Disclosure>
        )}
      </Form>
      {answer !== undefined && (
        <Answer
          {...{ description, answer }}
          operation={name}
          title={words.done}
          words={words.answer}
        />
      )}
    </Stack>
  );
}

interface KeyInputProps {
  kmip: Kmip;
  id: string;
  setId: (id: string) => void;
  /** What it has to be. */
  of: { types: readonly string[]; usage: string };
}

/** The key, by its identifier. Those of the client that let it be done are offered, and any other can be written. */
function KeyInput({ kmip, id, setId, of }: KeyInputProps) {
  const t = useTexts();
  const say = useFailureText();
  const named = useNamed();
  const { data, error } = useObjects({ owner: kmip.client, usage: of.usage });
  const keys = data?.items.filter(({ object_type: type }) => of.types.includes(type));
  const itsName = keys?.find((it) => it.id === id)?.names.join(", ");
  return (
    <TextInput
      label={t.key.label}
      hint={
        error !== null
          ? t.key.failed(say(error).text)
          : keys === undefined
            ? t.key.coming
            : keys.length === 0
              ? t.key.none(kmip.client, of.usage)
              : itsName === undefined || itsName === ""
                ? t.key.hint(keys.length)
                : t.key.is(itsName)
      }
      actions={<Tag name="UniqueIdentifier" />}
      required
      code
      known={keys?.map((it) => ({
        value: it.id,
        label: [it.names.join(", "), it.algorithm, it.length, named("state", it.state, it.state)]
          .filter((part) => part !== null && part !== "")
          .join(" · "),
      }))}
      value={id}
      onChange={setId}
    />
  );
}
