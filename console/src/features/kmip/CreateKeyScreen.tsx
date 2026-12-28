import { useState } from "react";

import { Form, Link, Stack, Text } from "#ui";

import { Answer } from "./Answer";
import { Described, type Description, type Kmip, KmipPage, Owner } from "./KmipPage";
import { type Algorithm, activationOf, lengthFor, said, usesFor, type When } from "./newObject";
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
  gcm: boolean;
  leaves: boolean;
  when: When;
}

/** What goes with an algorithm. With none, the server gives what is left out. */
const withAlgorithm = (algorithm: Algorithm | undefined) => ({
  algorithm: algorithm?.name ?? "",
  length: algorithm && lengthFor(algorithm),
  uses: algorithm === undefined ? [] : usesFor(algorithm.name),
  gcm: algorithm?.name === "AES",
});

function CreateKey({ kmip, description, algorithms }: CreateKeyProps) {
  const t = useTexts();
  const { ask, answer } = useOperation();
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
  const [waits, setWaits] = useState(false);
  const change = (part: Partial<NewKey>) => {
    setKey({ ...key, ...part });
  };
  const chosen = algorithms.find(({ name }) => name === key.algorithm);

  return (
    <Stack>
      <Form
        submitLabel={t.create.submit}
        submitDisabled={key.uses.length === 0 && !optional}
        changed={key !== start}
        onSubmit={async () => {
          await ask("Create", {
            ObjectType: "SymmetricKey",
            Attributes: {
              Name: said(key.name),
              CryptographicAlgorithm: said(key.algorithm),
              CryptographicLength: key.length,
              CryptographicUsageMask: key.uses.length === 0 ? undefined : key.uses,
              CryptographicParameters: key.gcm ? { BlockCipherMode: "GCM" } : undefined,
              Extractable: key.leaves ? undefined : false,
              ActivationDate: activationOf(key.when),
            },
          });
          setWaits(key.when.kind === "later");
          setKey(start);
        }}
      >
        <Owner kmip={kmip} />
        <NameInput
          value={key.name}
          onChange={(name) => {
            change({ name });
          }}
        />
        <AlgorithmSelect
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
            value={key.length}
            onChange={(length) => {
              change({ length });
            }}
          />
        )}
        <UsesInput
          description={description}
          among={usesOfASymmetricKey}
          optional={optional}
          value={key.uses}
          onChange={(uses) => {
            change({ uses });
          }}
        />
        {key.algorithm === "AES" && (
          <GcmCheckbox
            value={key.gcm}
            onChange={(gcm) => {
              change({ gcm });
            }}
          />
        )}
        <LeavesCheckbox
          value={key.leaves}
          onChange={(leaves) => {
            change({ leaves });
          }}
        />
        <WhenInput
          value={key.when}
          onChange={(when) => {
            change({ when });
          }}
        />
        {optional && (
          <Text muted>
            {t.create.defaults} <Link to="/kmip/operations/Query">{t.create.seeDefaults}</Link>
          </Text>
        )}
      </Form>
      {answer !== undefined && (
        <Answer
          {...{ description, answer, waits }}
          operation="Create"
          title={t.create.done}
          words={t.create.answer}
        />
      )}
    </Stack>
  );
}
