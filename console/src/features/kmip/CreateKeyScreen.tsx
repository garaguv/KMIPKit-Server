import { useState } from "react";

import { type KmipValues, kmipText } from "#lib/kmip";
import { Form, Grid, Link, Section, Stack, Text } from "#ui";

import { Fate } from "./Fate";
import { Described, type Description, type Kmip, KmipPage } from "./KmipPage";
import { Made } from "./Made";
import {
  type Algorithm,
  activationOf,
  differs,
  lengthFor,
  type Mode,
  modesFor,
  one,
  said,
  usesFor,
  usualLengths,
  type When,
  writtenFor,
} from "./newObject";
import {
  Algorithms,
  AlgorithmSelect,
  LeavesCheckbox,
  LengthInput,
  ModeInput,
  NameInput,
  UsesInput,
  WhenInput,
} from "./NewObjectFields";
import { useTexts } from "./texts";
import { isOfLength, useOperation } from "./useOperation";
import { bitsOfMask, textOf, WillBe } from "./WillBe";

/** What a symmetric key may be for. The rest of the mask is of a pair, or of who makes certificates. */
export const usesOfASymmetricKey = [
  "Encrypt",
  "Decrypt",
  "MACGenerate",
  "MACVerify",
  "WrapKey",
  "UnwrapKey",
  "DeriveKey",
];

/** Makes a symmetric key. */
export function CreateKeyScreen() {
  const t = useTexts();
  return (
    <KmipPage
      title={t.create.title}
      description={t.create.description}
      inside={[]}
      operation="Create"
    >
      {(kmip) => (
        <Described>
          {(description) => (
            <Algorithms kmip={kmip} description={description} call="CreateKey" keyClass="Symmetric">
              {(algorithms) => <CreateKey {...{ kmip, description, algorithms }} />}
            </Algorithms>
          )}
        </Described>
      )}
    </KmipPage>
  );
}

interface CreateKeyProps {
  kmip: Kmip;
  description: Description;
  algorithms: readonly Algorithm[];
}

interface NewKey {
  name: string;
  algorithm: string;
  length: number | undefined;
  uses: readonly string[];
  mode: Mode | undefined;
  leaves: boolean;
  when: When;
}

/** What goes with an algorithm. With none, the server gives what is left out. */
const withAlgorithm = (algorithm: Algorithm | undefined) => ({
  algorithm: algorithm?.name ?? "",
  length: algorithm && lengthFor(algorithm),
  uses: algorithm === undefined ? [] : usesFor(algorithm.name),
  mode: modesFor(algorithm?.name ?? "")[0],
});

/** The key as KMIP is asked for it, and as the page says that it will be. */
const attributesOf = (key: NewKey): KmipValues => ({
  Name: one(said(key.name)),
  CryptographicAlgorithm: said(key.algorithm),
  CryptographicLength: key.length,
  CryptographicUsageMask: key.uses.length === 0 ? undefined : key.uses,
  CryptographicParameters: one(writtenFor(key.mode)),
  Extractable: key.leaves ? undefined : false,
  ActivationDate: activationOf(key.when),
});

function CreateKey({ kmip, description, algorithms }: CreateKeyProps) {
  const t = useTexts();
  const { ask, outcome, wrong, mended } = useOperation();
  const optional = kmip.defaults_are_set;
  const [start] = useState<NewKey>(() => ({
    name: "",
    ...withAlgorithm(
      optional ? undefined : (algorithms.find(({ name }) => name === "AES") ?? algorithms[0]),
    ),
    leaves: true,
    when: { kind: "later" },
  }));
  const [key, setKey] = useState(start);
  const [made, setMade] = useState<{ answer: KmipValues; attributes: KmipValues }>();
  const [isAgain, setIsAgain] = useState(false);
  const change = (part: Partial<NewKey>) => {
    setKey({ ...key, ...part });
    mended(part);
  };
  const chosen = algorithms.find(({ name }) => name === key.algorithm);

  if (made !== undefined)
    return (
      <Made
        {...{ kmip, description }}
        answer={made.answer}
        title={t.create.done}
        objects={[
          {
            id: kmipText(made.answer.UniqueIdentifier),
            type: "SymmetricKey",
            what: t.create.what,
            attributes: made.attributes,
          },
        ]}
        againLabel={t.create.again}
        onAgain={() => {
          setMade(undefined);
          setIsAgain(true);
        }}
      />
    );

  const {
    CryptographicAlgorithm: algorithm,
    CryptographicLength: length,
    CryptographicUsageMask: mask,
    ...rest
  } = attributesOf(key);
  return (
    <WillBe
      {...{ kmip, isAgain }}
      of="key"
      title={t.will.made}
      what={t.will.key(textOf(algorithm), textOf(length), bitsOfMask(mask), optional)}
      when={key.when}
      secret={rest}
    >
      <Form
        submitLabel={t.create.submit}
        errors={wrong}
        changed={differs(key, start)}
        onSubmit={async () => {
          const attributes = attributesOf(key);
          const answer = await ask("Create", {
            ObjectType: "SymmetricKey",
            Attributes: attributes,
          });
          if (answer === undefined) return;
          setMade({ answer, attributes });
          setKey(start);
        }}
      >
        <Stack gap="vast">
          <Section title={t.groups.what}>
            <NameInput
              path="Attributes.Name"
              value={key.name}
              onChange={(name) => {
                change({ name });
              }}
            />
            <Grid>
              <AlgorithmSelect
                path="Attributes.CryptographicAlgorithm"
                names={algorithms.map(({ name }) => name)}
                optional={optional}
                value={key.algorithm}
                onChange={(name) => {
                  change(withAlgorithm(algorithms.find((it) => it.name === name)));
                }}
              />
              {chosen !== undefined && (
                <LengthInput
                  // Each algorithm has its own.
                  key={chosen.name}
                  lengths={chosen.lengths}
                  usual={usualLengths(chosen)}
                  path="Attributes.CryptographicLength"
                  refused={isOfLength(outcome)}
                  value={key.length}
                  onChange={(bits) => {
                    change({ length: bits });
                  }}
                />
              )}
            </Grid>
          </Section>
          <Section title={t.groups.uses}>
            <UsesInput
              path="Attributes.CryptographicUsageMask"
              description={description}
              among={usesOfASymmetricKey}
              optional={optional}
              value={key.uses}
              onChange={(uses) => {
                change({ uses });
              }}
            />
            <ModeInput
              modes={modesFor(key.algorithm)}
              value={key.mode ?? "none"}
              onChange={(mode) => {
                change({ mode });
              }}
            />
          </Section>
          <Section title={t.groups.when}>
            <WhenInput
              path="Attributes.ActivationDate"
              value={key.when}
              onChange={(when) => {
                change({ when });
              }}
            />
            <LeavesCheckbox
              of="key"
              value={key.leaves}
              onChange={(leaves) => {
                change({ leaves });
              }}
            />
          </Section>
          {optional && (
            <Text muted>
              {t.create.defaults} <Link to="/kmip/operations/Query">{t.create.seeDefaults}</Link>
            </Text>
          )}
        </Stack>
      </Form>
      <Fate operation="Create" client={kmip.client} outcome={outcome} />
    </WillBe>
  );
}
