import { useState } from "react";

import { type Schemas, useClients, useUnderWay } from "#api";
import { useNamed } from "#i18n";
import { Alert, DataView, Form, ItemList, RadioGroup, Select, Stack, Text, TextInput } from "#ui";

import { useTexts } from "./texts";

type Request = Schemas["AdoptionRequest"];

const states = ["PreActive", "Active", "Deactivated"] as const satisfies Request["state"][];

/** Asks what adopting some keys would do. Nothing is chosen for whoever asks: whose they are and how they are is not known. */
export function AdoptionForm({
  keepsState,
  keys,
  onKeys,
  busy,
  onTry,
}: {
  /** The backend says the state of each key, and then it is not asked for. */
  keepsState: boolean;
  keys: string[];
  onKeys: (keys: string[]) => void;
  /** An adoption is under way. */
  busy: boolean;
  onTry: (request: Request) => Promise<unknown>;
}) {
  const t = useTexts();
  const named = useNamed();
  const clients = useClients();
  const comparing = useUnderWay("comparison");
  const [owner, setOwner] = useState("");
  const [state, setState] = useState<(typeof states)[number]>();
  const [which, setWhich] = useState<"all" | "some" | undefined>(
    keys.length > 0 ? "some" : undefined,
  );
  // With none, the server would take it as every key.
  const nothingChosen = which === "some" && keys.length === 0;
  return (
    <DataView answer={clients} what={t.adopt.clients} empty="never">
      {({ items }) => (
        <Form
          submitLabel={t.adopt.try}
          submitDisabled={busy || comparing || nothingChosen}
          onSubmit={() =>
            onTry({
              owner,
              state: keepsState ? null : (state ?? null),
              keys: which === "some" ? keys : [],
              apply: false,
            })
          }
        >
          {comparing && (
            <Alert tone="info" title={t.oneAtATime}>
              <Text>{t.nowThereIs(named("task", "comparison", "comparison"))}</Text>
            </Alert>
          )}
          <Select
            label={t.adopt.owner}
            hint={t.adopt.ownerHint}
            required
            options={[
              { value: "", label: t.adopt.choose },
              ...items.map(({ name }) => ({ value: name, label: name })),
            ]}
            value={owner}
            onChange={setOwner}
          />
          {keepsState ? (
            <Text>{t.adopt.stateOfBackend}</Text>
          ) : (
            <RadioGroup
              label={t.adopt.state}
              hint={t.adopt.stateHint}
              required
              options={states.map((value) => ({
                value,
                label: named("state", value, value),
                hint: t.adopt.states[value],
              }))}
              value={state}
              onChange={setState}
            />
          )}
          <RadioGroup
            label={t.adopt.which}
            required
            options={[
              {
                value: "some",
                label: t.adopt.some,
                hint: t.adopt.someHint,
                children: (
                  <Stack gap="small">
                    <ItemList
                      label={t.adopt.keys}
                      hint={t.adopt.keysHint}
                      value={keys}
                      onChange={onKeys}
                      addLabel={t.adopt.addKey}
                      blank={() => ""}
                    >
                      {(item) => <TextInput {...item} code required />}
                    </ItemList>
                  </Stack>
                ),
              },
              { value: "all", label: t.adopt.all, hint: t.adopt.allHint },
            ]}
            value={which}
            onChange={setWhich}
          />
        </Form>
      )}
    </DataView>
  );
}
