import { useState } from "react";

import { fromHex } from "#lib/bytes";
import type { KmipValues } from "#lib/kmip";
import { keyOf, kmipObject, pemsOf } from "#lib/pem";
import { BytesInput, Form, type Pem, PemInput, RadioGroup, Select, Stack, Text } from "#ui";

import { Answer } from "./Answer";
import { usesOfASymmetricKey } from "./CreateKeyScreen";
import { Described, type Description, type Kmip, KmipPage, Owner, Tag } from "./KmipPage";
import { activationOf, bitsOf, said, usesFor, type When } from "./newObject";
import {
  Algorithms,
  AlgorithmSelect,
  GcmCheckbox,
  LeavesCheckbox,
  LengthInput,
  NameInput,
  UsesInput,
  WhenInput,
} from "./NewObjectFields";
import { useTexts } from "./texts";
import { useOperation } from "./useOperation";

/** What has a form here, with what each may be used for and what it is used for most often. */
const types = {
  Certificate: { among: ["Verify", "Encrypt", "CertificateSign", "CRLSign"], usual: ["Verify"] },
  PublicKey: { among: ["Verify", "Encrypt", "WrapKey", "KeyAgreement"], usual: ["Verify"] },
  PrivateKey: { among: ["Sign", "Decrypt", "UnwrapKey", "KeyAgreement"], usual: ["Sign"] },
  SymmetricKey: { among: usesOfASymmetricKey, usual: usesFor("AES") },
  SecretData: { among: [], usual: [] },
} as const satisfies Record<string, { among: readonly string[]; usual: readonly string[] }>;

type Type = keyof typeof types;
const allTypes = Object.keys(types) as Type[];

/** Gives the server a certificate, a key or a secret that was made in another place. */
export function RegisterScreen() {
  const t = useTexts();
  return (
    <KmipPage
      title={t.register.title}
      description={t.register.description}
      inside={[]}
      operation="Register"
    >
      {(kmip) => (
        <Described>{(description) => <Register kmip={kmip} description={description} />}</Described>
      )}
    </KmipPage>
  );
}

interface NewObject {
  type: Type;
  /** A certificate or a key of a pair. */
  pem: Pem | undefined;
  /** A symmetric key or a secret, in hexadecimal. */
  bytes: string | undefined;
  /** Of a key whose PEM does not say it, or that has no PEM. */
  algorithm: string;
  length: number | undefined;
  secret: string;
  name: string;
  uses: readonly string[];
  gcm: boolean;
  leaves: boolean;
  when: When;
}

const start: NewObject = {
  type: "Certificate",
  pem: undefined,
  bytes: undefined,
  algorithm: "",
  length: undefined,
  secret: "Password",
  name: "",
  uses: types.Certificate.usual,
  gcm: false,
  leaves: true,
  when: { kind: "later" },
};

/** What a PEM says of its key. */
const factsOf = ({ kind, bytes }: Pem) => keyOf(kind, fromHex(bytes) ?? new Uint8Array());

/** The object as KMIP writes it, under its tag. */
function objectOf({ type, pem, bytes, algorithm, length, secret }: NewObject): KmipValues {
  if (pem !== undefined) {
    const { object = {} } = kmipObject(pem) ?? {};
    const { KeyBlock: block } = object;
    // What the PEM does not say was asked for.
    const facts =
      block === undefined || factsOf(pem) !== undefined
        ? {}
        : {
            KeyBlock: {
              ...(block as KmipValues),
              CryptographicAlgorithm: algorithm,
              CryptographicLength: length,
            },
          };
    return { [type]: { ...object, ...facts } };
  }
  const key = { KeyFormatType: "Raw", KeyValue: { KeyMaterial: bytes } };
  if (type === "SecretData") return { SecretData: { SecretDataType: secret, KeyBlock: key } };
  return {
    SymmetricKey: {
      KeyBlock: {
        ...key,
        CryptographicAlgorithm: algorithm,
        CryptographicLength: bitsOf(algorithm, bytes ?? ""),
      },
    },
  };
}

function Register({ kmip, description }: { kmip: Kmip; description: Description }) {
  const t = useTexts();
  const { ask, answer } = useOperation();
  const [object, setObject] = useState(start);
  const [waits, setWaits] = useState(false);
  // The controls that had a secret are drawn again, with nothing of it.
  const [round, setRound] = useState(0);
  const change = (part: Partial<NewObject>) => {
    setObject({ ...object, ...part });
  };
  const { type, pem } = object;
  const described = allTypes.filter((it) =>
    description.objects.some(({ object_type }) => object_type === it),
  );
  /** What comes in a PEM. The rest is its bytes. */
  const inPem = type === "SymmetricKey" || type === "SecretData" ? undefined : type;
  const { among } = types[type];

  /** What is asked for of each type. */
  const material =
    inPem !== undefined ? (
      <>
        <PemInput
          label={t.register.pem}
          hint={t.register.pemHints[inPem]}
          actions={<Tag name={inPem} />}
          required
          accept={pemsOf(inPem)}
          value={pem}
          onChange={(read) => {
            change({ pem: read, algorithm: "", length: undefined });
          }}
        />
        {pem !== undefined && inPem !== "Certificate" && (
          <KeyFacts description={description} object={object} pem={pem} onChange={change} />
        )}
      </>
    ) : (
      <>
        {type === "SymmetricKey" ? (
          <Algorithms {...{ kmip, description }} call="ImportKey" keyClass="Symmetric">
            {(algorithms) => (
              <AlgorithmSelect
                names={algorithms.map(({ name }) => name)}
                value={object.algorithm}
                onChange={(algorithm) => {
                  change({ algorithm, uses: usesFor(algorithm), gcm: algorithm === "AES" });
                }}
              />
            )}
          </Algorithms>
        ) : (
          <Select
            label={t.register.secretType}
            actions={<Tag name="SecretDataType" />}
            options={(description.enumerations.SecretDataType ?? []).map((it) => ({
              value: it,
              label: it,
            }))}
            value={object.secret}
            onChange={(secret) => {
              change({ secret });
            }}
          />
        )}
        <BytesInput
          key={type}
          label={t.register.bytes[type === "SymmetricKey" ? "SymmetricKey" : "SecretData"]}
          hint={t.register.once}
          actions={<Tag name="KeyMaterial" />}
          required
          secret
          form={type === "SymmetricKey" ? "hexadecimal" : "text"}
          value={object.bytes}
          onChange={(bytes) => {
            change({ bytes });
          }}
        />
        {type === "SymmetricKey" && object.bytes !== undefined && object.algorithm !== "" && (
          <Text muted>{t.length.is(bitsOf(object.algorithm, object.bytes))}</Text>
        )}
      </>
    );

  return (
    <Stack>
      <Form
        key={round}
        submitLabel={t.register.submit}
        submitDisabled={among.length > 0 && object.uses.length === 0}
        changed={object !== start}
        onSubmit={async () => {
          const gcm = type === "SymmetricKey" && object.gcm;
          await ask("Register", {
            ObjectType: type,
            Attributes: {
              Name: said(object.name),
              CryptographicUsageMask: object.uses.length === 0 ? undefined : object.uses,
              CryptographicParameters: gcm ? { BlockCipherMode: "GCM" } : undefined,
              Extractable: object.leaves ? undefined : false,
              ActivationDate: activationOf(object.when),
            },
            ...objectOf(object),
          });
          setWaits(object.when.kind === "later");
          setObject(start);
          setRound(round + 1);
        }}
      >
        <Owner kmip={kmip} />
        <RadioGroup
          label={t.register.what}
          actions={<Tag name="ObjectType" />}
          options={described.map((it) => ({ value: it, label: t.register.types[it] }))}
          value={type}
          onChange={(chosen) => {
            change({
              type: chosen,
              pem: undefined,
              bytes: undefined,
              algorithm: "",
              length: undefined,
              uses: types[chosen].usual,
              gcm: false,
              leaves: true,
            });
          }}
        />
        {material}
        <NameInput
          value={object.name}
          onChange={(name) => {
            change({ name });
          }}
        />
        {among.length > 0 && (
          <UsesInput
            description={description}
            among={among}
            value={object.uses}
            onChange={(uses) => {
              change({ uses });
            }}
          />
        )}
        {type === "SymmetricKey" && object.algorithm === "AES" && (
          <GcmCheckbox
            value={object.gcm}
            onChange={(gcm) => {
              change({ gcm });
            }}
          />
        )}
        {type !== "Certificate" && type !== "PublicKey" && (
          <LeavesCheckbox
            value={object.leaves}
            onChange={(leaves) => {
              change({ leaves });
            }}
          />
        )}
        <WhenInput
          value={object.when}
          onChange={(when) => {
            change({ when });
          }}
        />
      </Form>
      {answer !== undefined && (
        <Answer
          {...{ description, answer, waits }}
          operation="Register"
          title={t.register.done}
          words={t.register.answer}
        />
      )}
    </Stack>
  );
}

interface KeyFactsProps {
  description: Description;
  object: NewObject;
  pem: Pem;
  onChange: (part: Partial<NewObject>) => void;
}

/** The algorithm and the length of a key: what its PEM says or, if this page does not know it, what is asked for. */
function KeyFacts({ description, object, pem, onChange }: KeyFactsProps) {
  const t = useTexts();
  const facts = factsOf(pem);
  if (facts !== undefined) return <Text>{t.register.is(facts.algorithm, facts.length)}</Text>;
  return (
    <>
      <Text>{t.register.unknown}</Text>
      <AlgorithmSelect
        names={description.enumerations.CryptographicAlgorithm ?? []}
        value={object.algorithm}
        onChange={(algorithm) => {
          onChange({ algorithm });
        }}
      />
      <LengthInput
        value={object.length}
        onChange={(length) => {
          onChange({ length });
        }}
      />
    </>
  );
}
