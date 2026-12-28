import { useState } from "react";

import { kmipText } from "#lib/kmip";
import { Checkbox, Form, RadioGroup, Stack } from "#ui";

import { Answer } from "./Answer";
import { Described, type Description, type Kmip, KmipPage, Owner, Tag } from "./KmipPage";
import {
  type Algorithm,
  activationOf,
  lengthFor,
  parametersOf,
  type Purpose,
  purposes,
  purposesOf,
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

function CreatePair({ kmip, description, algorithms }: CreatePairProps) {
  const t = useTexts();
  const { ask, answer } = useOperation();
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
  const [waits, setWaits] = useState(false);
  const change = (part: Partial<NewPair>) => {
    setPair({ ...pair, ...part });
  };
  const chosen = algorithms.find(({ name }) => name === pair.algorithm);
  const parameters = parametersOf(pair.algorithm, pair.length, pair.purpose);
  const uses = purposes[pair.purpose];

  return (
    <Stack>
      <Form
        submitLabel={t.pair.submit}
        changed={pair !== start}
        onSubmit={async () => {
          await ask("CreateKeyPair", {
            CommonAttributes: {
              CryptographicAlgorithm: said(pair.algorithm),
              CryptographicLength: saysItsLength(pair.algorithm) ? undefined : pair.length,
              CryptographicParameters: pair.written ? parameters : undefined,
              ActivationDate: activationOf(pair.when),
            },
            PrivateKeyAttributes: {
              Name: said(pair.privateName),
              CryptographicUsageMask: uses.private,
              Extractable: pair.leaves ? undefined : false,
            },
            PublicKeyAttributes: {
              Name: said(pair.publicName),
              CryptographicUsageMask: uses.public,
            },
          });
          setWaits(pair.when.kind === "later");
          setPair(start);
        }}
      >
        <Owner kmip={kmip} />
        <NameInput
          label={t.pair.privateName}
          value={pair.privateName}
          onChange={(privateName) => {
            change({ privateName });
          }}
        />
        <NameInput
          label={t.pair.publicName}
          value={pair.publicName}
          onChange={(publicName) => {
            change({ publicName });
          }}
        />
        <AlgorithmSelect
          names={algorithms.map(({ name }) => name)}
          optional={optional}
          value={pair.algorithm}
          onChange={(name) => {
            change(withAlgorithm(algorithms.find((it) => it.name === name)));
          }}
        />
        {chosen !== undefined && !saysItsLength(chosen.name) && (
          <LengthInput
            key={chosen.name}
            lengths={chosen.lengths}
            value={pair.length}
            onChange={(length) => {
              change({ length });
            }}
          />
        )}
        <RadioGroup
          label={t.pair.purpose}
          actions={<Tag name="CryptographicUsageMask" />}
          options={purposesOf(pair.algorithm).map((it) => ({ value: it, ...t.pair.purposes[it] }))}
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
        <LeavesCheckbox
          value={pair.leaves}
          onChange={(leaves) => {
            change({ leaves });
          }}
        />
        <WhenInput
          value={pair.when}
          onChange={(when) => {
            change({ when });
          }}
        />
      </Form>
      {answer !== undefined && (
        <Answer
          {...{ description, answer, waits }}
          operation="CreateKeyPair"
          title={t.pair.done}
          words={t.pair.answer}
        />
      )}
    </Stack>
  );
}
