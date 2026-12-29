import { useState } from "react";

import { type KmipValues, kmipText } from "#lib/kmip";
import { Checkbox, Form, Grid, RadioGroup, Section, Stack } from "#ui";

import { Fate } from "./Fate";
import { Described, type Description, type Kmip, KmipPage, Tag } from "./KmipPage";
import { Made } from "./Made";
import {
  type Algorithm,
  activationOf,
  differs,
  lengthFor,
  parametersOf,
  type Purpose,
  purposes,
  purposesOf,
  one,
  said,
  saysItsLength,
  type When,
} from "./newObject";
import {
  Algorithms,
  AlgorithmSelect,
  LeavesCheckbox,
  LengthInput,
  NameInput,
  WhenInput,
} from "./NewObjectFields";
import { useTexts } from "./texts";
import { useOperation } from "./useOperation";
import { textOf, WillBe } from "./WillBe";

/** Makes a private key and its public one. */
export function CreatePairScreen() {
  const t = useTexts();
  return (
    <KmipPage
      title={t.pair.title}
      description={t.pair.description}
      inside={[]}
      operation="CreateKeyPair"
    >
      {(kmip) => (
        <Described>
          {(description) => (
            <Algorithms
              kmip={kmip}
              description={description}
              call="CreateKeyPair"
              keyClass="Private"
            >
              {(algorithms) => <CreatePair {...{ kmip, description, algorithms }} />}
            </Algorithms>
          )}
        </Described>
      )}
    </KmipPage>
  );
}

interface CreatePairProps {
  kmip: Kmip;
  description: Description;
  algorithms: readonly Algorithm[];
}

interface NewPair {
  privateName: string;
  publicName: string;
  algorithm: string;
  length: number | undefined;
  purpose: Purpose;
  /** How it is used goes written on both keys. */
  written: boolean;
  leaves: boolean;
  when: When;
}

const withAlgorithm = (algorithm: Algorithm | undefined) => ({
  algorithm: algorithm?.name ?? "",
  length: algorithm && lengthFor(algorithm),
  purpose: purposesOf(algorithm?.name ?? "")[0] ?? "sign",
});

/** What both keys have. */
const commonOf = (pair: NewPair): KmipValues => ({
  CryptographicAlgorithm: said(pair.algorithm),
  CryptographicLength: saysItsLength(pair.algorithm) ? undefined : pair.length,
  CryptographicParameters: pair.written
    ? one(parametersOf(pair.algorithm, pair.length, pair.purpose))
    : undefined,
  ActivationDate: activationOf(pair.when),
});
const privateOf = (pair: NewPair): KmipValues => ({
  Name: one(said(pair.privateName)),
  CryptographicUsageMask: purposes[pair.purpose].private,
  Extractable: pair.leaves ? undefined : false,
});
const publicOf = (pair: NewPair): KmipValues => ({
  Name: one(said(pair.publicName)),
  CryptographicUsageMask: purposes[pair.purpose].public,
});

function CreatePair({ kmip, description, algorithms }: CreatePairProps) {
  const t = useTexts();
  const { ask, outcome, wrong, mended } = useOperation();
  const optional = kmip.defaults_are_set;
  const [start] = useState<NewPair>(() => ({
    privateName: "",
    publicName: "",
    ...withAlgorithm(optional ? undefined : algorithms[0]),
    written: true,
    leaves: false,
    when: { kind: "later" },
  }));
  const [pair, setPair] = useState(start);
  const [made, setMade] = useState<{
    answer: KmipValues;
    privateKey: KmipValues;
    publicKey: KmipValues;
  }>();
  const [isAgain, setIsAgain] = useState(false);
  const change = (part: Partial<NewPair>) => {
    setPair({ ...pair, ...part });
    mended(part);
  };
  const chosen = algorithms.find(({ name }) => name === pair.algorithm);
  const parameters = parametersOf(pair.algorithm, pair.length, pair.purpose);

  if (made !== undefined)
    return (
      <Made
        {...{ kmip, description }}
        answer={made.answer}
        title={t.pair.done}
        objects={[
          {
            id: kmipText(made.answer.PrivateKeyUniqueIdentifier),
            type: "PrivateKey",
            what: t.pair.privateKey,
            attributes: made.privateKey,
          },
          {
            id: kmipText(made.answer.PublicKeyUniqueIdentifier),
            type: "PublicKey",
            what: t.pair.publicKey,
            attributes: made.publicKey,
          },
        ]}
        againLabel={t.pair.again}
        onAgain={() => {
          setMade(undefined);
          setIsAgain(true);
        }}
      />
    );

  const common = commonOf(pair);
  return (
    <WillBe
      {...{ kmip, isAgain }}
      of="pair"
      title={t.will.made}
      what={t.will.pair(
        textOf(common.CryptographicAlgorithm),
        textOf(common.CryptographicLength),
        pair.purpose,
      )}
      when={pair.when}
      secret={privateOf(pair)}
    >
      <Form
        submitLabel={t.pair.submit}
        errors={wrong}
        changed={differs(pair, start)}
        onSubmit={async () => {
          const [both, privateKey, publicKey] = [commonOf(pair), privateOf(pair), publicOf(pair)];
          const answer = await ask("CreateKeyPair", {
            CommonAttributes: both,
            PrivateKeyAttributes: privateKey,
            PublicKeyAttributes: publicKey,
          });
          if (answer === undefined) return;
          setMade({
            answer,
            privateKey: { ...both, ...privateKey },
            publicKey: { ...both, ...publicKey },
          });
          setPair(start);
        }}
      >
        <Stack gap="vast">
          <Section title={t.groups.what}>
            <Grid>
              <NameInput
                label={t.pair.privateName}
                path="PrivateKeyAttributes.Name"
                value={pair.privateName}
                onChange={(privateName) => {
                  change({ privateName });
                }}
              />
              <NameInput
                label={t.pair.publicName}
                path="PublicKeyAttributes.Name"
                value={pair.publicName}
                onChange={(publicName) => {
                  change({ publicName });
                }}
              />
              <AlgorithmSelect
                path="CommonAttributes.CryptographicAlgorithm"
                names={algorithms.map(({ name }) => name)}
                optional={optional}
                value={pair.algorithm}
                onChange={(name) => {
                  change(withAlgorithm(algorithms.find((it) => it.name === name)));
                }}
              />
              {chosen !== undefined && !saysItsLength(chosen.name) && (
                <LengthInput
                  path="CommonAttributes.CryptographicLength"
                  key={chosen.name}
                  lengths={chosen.lengths}
                  value={pair.length}
                  onChange={(length) => {
                    change({ length });
                  }}
                />
              )}
            </Grid>
          </Section>
          <Section title={t.groups.uses}>
            <RadioGroup
              label={t.pair.purpose}
              actions={<Tag name="CryptographicUsageMask" />}
              options={purposesOf(pair.algorithm).map((it) => ({
                value: it,
                ...t.pair.purposes[it],
              }))}
              value={pair.purpose}
              onChange={(purpose) => {
                change({ purpose });
              }}
            />
            {parameters !== undefined && (
              <Checkbox
                label={t.pair.written}
                hint={t.pair.writes(kmipText(parameters))}
                actions={<Tag name="CryptographicParameters" />}
                checked={pair.written}
                onChange={(written) => {
                  change({ written });
                }}
              />
            )}
          </Section>
          <Section title={t.groups.when}>
            <WhenInput
              path="CommonAttributes.ActivationDate"
              value={pair.when}
              onChange={(when) => {
                change({ when });
              }}
            />
            <LeavesCheckbox
              of="pair"
              value={pair.leaves}
              onChange={(leaves) => {
                change({ leaves });
              }}
            />
          </Section>
        </Stack>
      </Form>
      <Fate operation="CreateKeyPair" client={kmip.client} outcome={outcome} />
    </WillBe>
  );
}
