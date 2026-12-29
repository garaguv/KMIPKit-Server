import { useState } from "react";

import { type Schemas, useClients, useTenants, useUnderWay } from "#api";
import { useNamed } from "#i18n";
import { Alert, DataView, Form, ItemList, RadioGroup, Select, Text, TextInput } from "#ui";

import { useTexts } from "./texts";

type Request = Schemas["AdoptionRequest"];

const states = ["PreActive", "Active", "Deactivated"] as const satisfies Request["state"][];

/** What is written in the form, which is of the whole screen: one goes and comes to choose keys among the differences. */
export interface AdoptionDraft {
  owner: string;
  state: (typeof states)[number] | undefined;
  which: "all" | "some" | undefined;
  /** The keys that were chosen, by what the backend calls them or by their label. */
  keys: string[];
}

export const emptyDraft: AdoptionDraft = {
  owner: "",
  state: undefined,
  which: undefined,
  keys: [],
};

/** Asks what adopting some keys would do. Nothing is chosen for whoever asks: whose they are and how they are is not known. */
export function AdoptionForm({
  keepsState,
  draft,
  onDraft,
  busy,
  onTry,
}: {
  /** The backend says the state of each key, and then it is not asked for. */
  keepsState: boolean;
  draft: AdoptionDraft;
  onDraft: (draft: AdoptionDraft) => void;
  /** An adoption is under way. */
  busy: boolean;
  onTry: (request: Request) => Promise<unknown>;
}) {
  const t = useTexts();
  const named = useNamed();
  const clients = useClients();
  const tenants = useTenants();
  const comparing = useUnderWay("comparison");
  const { owner, state, which, keys } = draft;
  const write = (some: Partial<AdoptionDraft>) => {
    onDraft({ ...draft, ...some });
  };
  // With none, the server would take it as every key.
  const nothingChosen = which === "some" && keys.length === 0;
  const [tried, setTried] = useState(false);
  return (
    <DataView answer={clients} what={t.adopt.clients} empty="never">
      {({ items }) => (
        <Form
          submitLabel={t.adopt.try}
          busy={busy}
          submitDisabled={comparing}
          onSubmit={async () => {
            setTried(nothingChosen);
            if (nothingChosen) return;
            await onTry({
              owner,
              state: keepsState ? null : (state ?? null),
              keys: which === "some" ? keys : [],
              apply: false,
            });
          }}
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
              ...items.map(({ name, tenant }) => {
                const of = tenants.of(tenant);
                return { value: name, label: of === undefined ? name : t.adopt.ofTenant(name, of) };
              }),
            ]}
            value={owner}
            onChange={(name) => {
              write({ owner: name });
            }}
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
              onChange={(chosen) => {
                write({ state: chosen });
              }}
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
                  <ItemList
                    label={t.adopt.keys}
                    hint={t.adopt.keysHint}
                    value={keys}
                    onChange={(chosen) => {
                      write({ keys: chosen });
                    }}
                    addLabel={t.adopt.addKey}
                    blank={() => ""}
                  >
                    {(item) => <TextInput {...item} code required />}
                  </ItemList>
                ),
              },
              { value: "all", label: t.adopt.all, hint: t.adopt.allHint },
            ]}
            value={which}
            onChange={(chosen) => {
              // One to be written: the browser says it if it is left empty.
              write({ which: chosen, keys: chosen === "some" && keys.length === 0 ? [""] : keys });
            }}
          />
          {tried && nothingChosen && <Alert tone="danger" title={t.adopt.noKey} announce />}
        </Form>
      )}
    </DataView>
  );
}
