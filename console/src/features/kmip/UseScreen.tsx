import { useState } from "react";
import { useNavigate, useParams, useSearchParams } from "react-router";

import type { KmipValues } from "#lib/kmip";
import { useAskObject } from "#api";
import { identifierOf } from "#lib/identifier";
import {
  Button,
  BytesInput,
  Disclosure,
  Form,
  Grid,
  NumberInput,
  Section,
  Select,
  Text,
} from "#ui";

import { Answer } from "./Answer";
import { Fate } from "./Fate";
import { KeyInput } from "./KeyInput";
import { Described, type Description, type Kmip, KmipPage, NoSuch, Tag } from "./KmipPage";
import { differs } from "./newObject";
import { useTexts } from "./texts";
import { useOperation } from "./useOperation";
import { type Keys, useKeys } from "./useKeys";
import { asksOf, small, type UseName } from "./uses";

/** What the form of an operation begins with. */
interface Beginning {
  id: string;
  /** In hexadecimal, by their tag. */
  bytes: Readonly<Record<string, string | undefined>>;
  how: Readonly<Record<string, string>>;
}

/** Does something with a key on a small text: `/kmip/use/Encrypt`. `?object=` is the key that is chosen already. */
export function UseScreen() {
  const t = useTexts();
  const navigate = useNavigate();
  const { operation } = useParams();
  const [search] = useSearchParams();
  // It goes from one operation to its opposite in here, and not in the address: it may be what somebody wants nobody to read.
  const [carried, setCarried] = useState<Beginning & { to: UseName }>();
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
          {(it) => {
            const form = {
              kmip,
              name,
              description: it,
              begins:
                carried?.to === name
                  ? carried
                  : {
                      id: search.get("object") ?? "",
                      bytes: {},
                      // With no key, nothing else says it.
                      how: name === "Hash" ? { HashingAlgorithm: "SHA_256" } : {},
                    },
              onCarry: (to: UseName, beginning: Beginning) => {
                setCarried({ ...beginning, to });
                void navigate(`/kmip/use/${to}`);
              },
            };
            const { key } = asksOf(name);
            return key === undefined ? (
              <UseForm key={name} {...form} id="" setId={noId} />
            ) : (
              <WithKeys key={name} {...form} />
            );
          }}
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
  /** What the button says that takes the answer to the opposite operation. */
  carry?: string;
}

interface UseFormProps {
  kmip: Kmip;
  description: Description;
  name: UseName;
  begins: Beginning;
  /** Those of the client that let it be done. There are none to ask for if no key is used. */
  keys?: Keys;
  id: string;
  setId: (id: string) => void;
  onCarry: (to: UseName, beginning: Beginning) => void;
}

/** The form with the keys of the client that let it be done. */
function WithKeys(form: Omit<UseFormProps, "keys" | "id" | "setId">) {
  const [id, setId] = useState(form.begins.id);
  const keys = useKeys(form.kmip, form.name, id, form.begins.id);
  return <UseForm {...form} {...{ id, setId, keys }} />;
}

const noId = () => undefined;

const additional = "AuthenticatedEncryptionAdditionalData";

function UseForm({ kmip, description, name, begins, keys, id, setId, onCarry }: UseFormProps) {
  const t = useTexts();
  const { ask, outcome, wrong } = useOperation();
  const { key, asks, may, parameters, opposite } = asksOf(name);
  const words: Words = t.use[name];
  const askObject = useAskObject();
  const known = keys?.known;
  const [length, setLength] = useState<number | undefined>(32);
  const [bytes, setBytes] = useState(begins.bytes);
  const [how, setHow] = useState(begins.how);
  /** What the answer that is seen is of. */
  const [sent, setSent] = useState({ ...begins, length });
  const said = Object.entries(how).filter(([, value]) => value !== "");
  const isOld = differs(
    { id, bytes, how, length },
    { id: sent.id, bytes: sent.bytes, how: sent.how, length: sent.length },
  );

  const bytesOf = (tag: string, required: boolean) => (
    <BytesInput
      key={tag}
      label={words.asks[tag]?.label ?? tag}
      hint={words.asks[tag]?.hint}
      path={tag}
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
        path={`CryptographicParameters.${tag}`}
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

  /** The key that was used or, if it is one half of a pair and the other undoes it, the other. Nothing, if it is not known. */
  async function keyFor(types: readonly string[]): Promise<string> {
    const own = identifierOf(sent.id, keys?.items);
    const type = keys?.items.find((it) => it.id === own)?.object_type ?? "";
    if (types.includes(type)) return own;
    const half = new Map([
      ["PrivateKey", "PublicKeyLink"],
      ["PublicKey", "PrivateKeyLink"],
    ]).get(type);
    if (half === undefined) return "";
    try {
      const { links } = await askObject(own);
      return links.find((it) => it.type === half && it.exists)?.id ?? "";
    } catch {
      // It is chosen there.
      return "";
    }
  }

  /** What was given and what came back, as the opposite operation asks for them. */
  async function carry(to: UseName, given: KmipValues) {
    const next = asksOf(to);
    const all: KmipValues = { ...sent.bytes, ...given };
    const taken = [...next.asks, ...next.may].flatMap((tag) => {
      const value = all[tag];
      return typeof value === "string" ? [[tag, value] as const] : [];
    });
    onCarry(to, {
      id: await keyFor(next.key?.types ?? []),
      bytes: Object.fromEntries(taken),
      how: sent.how,
    });
  }
  const other = small.find((it) => it === opposite && kmip.operations.includes(it));

  return (
    <Grid size="large" gap="vast">
      <Form
        submitLabel={words.submit}
        errors={wrong}
        changed={differs(bytes, sent.bytes)}
        onSubmit={async () => {
          // Until the keys come there is no control in the page that would say that one is missing.
          if (key !== undefined && id.trim() === "") throw new Error(t.key.missing);
          const values: KmipValues = {
            ...(key !== undefined && { UniqueIdentifier: identifierOf(id, keys?.items) }),
            ...(asks.includes("DataLength") && { DataLength: length }),
            ...(said.length > 0 && { CryptographicParameters: Object.fromEntries(said) }),
            ...bytes,
          };
          if ((await ask(name, values)) !== undefined) setSent({ id, bytes, how, length });
        }}
      >
        {keys !== undefined && (
          <KeyInput {...{ kmip, keys, id, setId }} operation={name} chosen={begins.id} />
        )}
        {asks.map((tag) =>
          tag === "DataLength" ? (
            <NumberInput
              key={tag}
              label={words.asks[tag]?.label ?? tag}
              path={tag}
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
        {may.filter((tag) => tag !== additional).map((tag) => bytesOf(tag, false))}
        {may.includes(additional) && (
          <Disclosure
            title={t.additional.title}
            description={t.additional.description}
            // Whoever encrypted with it cannot decrypt without it, and has to see that it is asked for.
            open={name === "Decrypt" || begins.bytes[additional] !== undefined}
          >
            {bytesOf(additional, false)}
          </Disclosure>
        )}
        {key === undefined ? (
          parameters.map(parameterOf)
        ) : (
          <Disclosure
            title={t.parameters.title}
            description={t.parameters.description}
            open={Object.values(begins.how).some((it) => it !== "")}
          >
            {parameters.map(parameterOf)}
          </Disclosure>
        )}
      </Form>
      <Section title={t.result.title}>
        {outcome === undefined && <Text muted>{t.result.none}</Text>}
        <Fate operation={name} client={kmip.client} outcome={outcome} modeIn={t.parameters.title} />
        {outcome?.kind === "done" && (
          <>
            {isOld && <Text>{t.result.old}</Text>}
            <Answer
              {...{ description, answer: outcome.answer }}
              operation={name}
              title={words.done}
              words={words.answer}
              objects={known}
              actions={
                other !== undefined &&
                words.carry !== undefined && (
                  <Button
                    label={words.carry}
                    onPress={() => {
                      void carry(other, outcome.answer);
                    }}
                  />
                )
              }
            />
          </>
        )}
      </Section>
    </Grid>
  );
}
