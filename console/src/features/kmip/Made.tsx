import type { KmipValues } from "#lib/kmip";
import { kmipSecrets, kmipText } from "#lib/kmip";
import { visible } from "#lib/visible";
import type { KmipAnswer } from "#api";
import {
  Alert,
  Arrival,
  Button,
  Card,
  Disclosure,
  Identifier,
  Inline,
  JsonTree,
  KeyMark,
  Link,
  Moment,
  Stack,
  StatusBadge,
  Text,
} from "#ui";

import { Fate } from "./Fate";
import type { Description, Kmip } from "./KmipPage";
import { kindOf } from "./newObject";
import { useTexts } from "./texts";
import { useOperation } from "./useOperation";
import { asksOf, small } from "./uses";

/** An object that there is now, by what was asked for. */
export interface NewObject {
  id: string;
  /** Its Object Type in KMIP. */
  type: string;
  /** What it is, for who made it: "The private key". */
  what: string;
  /** The attributes that were sent for it: its name, what it is for, and when it may be used. */
  attributes: KmipValues;
}

export interface MadeProps {
  kmip: Kmip;
  description: Description;
  answer: KmipAnswer;
  /** What was done: "The key is made". */
  title: string;
  objects: readonly NewObject[];
  /** The text of the button that begins again: "Make another". */
  againLabel: string;
  onAgain: () => void;
}

/** What was made, in the place of its form: each object, how it is, and what comes next. */
export function Made({
  kmip,
  description,
  answer,
  title,
  objects,
  againLabel,
  onAgain,
}: MadeProps) {
  const t = useTexts();
  return (
    <Arrival label={title}>
      <Stack>
        <Alert tone="success" title={title} announce />
        {objects.map((object) => (
          <AnObject key={object.id} kmip={kmip} object={object} isAlone={objects.length === 1} />
        ))}
        <Inline>
          <Button label={againLabel} icon="plus" onPress={onAgain} />
        </Inline>
        <Disclosure title={t.answer.whole}>
          <JsonTree
            label={t.answer.whole}
            value={answer.payload}
            secrets={kmipSecrets(description)}
          />
        </Disclosure>
      </Stack>
    </Arrival>
  );
}

function AnObject({
  kmip,
  object: { id, type, what, attributes },
  isAlone,
}: {
  kmip: Kmip;
  object: NewObject;
  isAlone: boolean;
}) {
  const t = useTexts();
  const says = t.made[kindOf(type)];
  const { ask, outcome } = useOperation();
  const { Name: name, ActivationDate: from, CryptographicUsageMask: mask } = attributes;
  // With a date it is the clock of the server that says whether it came, and nobody asked it.
  const state = outcome?.kind === "done" ? "Active" : from === undefined ? "PreActive" : undefined;
  const itsUses = Array.isArray(mask) ? mask.map(String) : [];
  const next = small.find((it) => {
    const { key } = asksOf(it);
    return (
      key !== undefined &&
      key.types.includes(type) &&
      itsUses.includes(key.usage) &&
      kmip.operations.includes(it)
    );
  });
  const to = `/objects/${encodeURIComponent(id)}` as const;
  return (
    <Card
      title={name === undefined ? what : visible(kmipText(name))}
      description={name === undefined ? says.noName : what}
    >
      <Inline gap="huge">
        <KeyMark identifier={id} state={state ?? ""} size="large" />
        <Stack gap="tiny">
          {state !== undefined && <StatusBadge kind="state" name={state} />}
          <Identifier to={to}>{id}</Identifier>
        </Stack>
      </Inline>
      {state === "PreActive" && <Text>{says.waits}</Text>}
      {state === "Active" && <Text>{says.active}</Text>}
      {from !== undefined && (
        <Inline gap="tiny">
          <Text inline>{says.from}</Text>
          <Moment at={from instanceof Date ? from.toISOString() : kmipText(from)} />
        </Inline>
      )}
      <Inline gap="medium">
        {state === "PreActive" && kmip.operations.includes("Activate") && (
          <Button
            label={says.activate}
            tone={isAlone ? "accent" : "neutral"}
            busy={outcome?.kind === "waiting"}
            onPress={() => {
              void ask("Activate", { UniqueIdentifier: id });
            }}
          />
        )}
        <Link to={to}>{says.open}</Link>
        {state === "Active" && next !== undefined && (
          <Link to={`/kmip/use/${next}?object=${encodeURIComponent(id)}`}>
            {says.use(t.use[next].title)}
          </Link>
        )}
      </Inline>
      {outcome?.kind === "done" && (
        <Arrival label={says.activated}>
          <Alert tone="success" title={says.activated} announce />
        </Arrival>
      )}
      <Fate operation="Activate" client={kmip.client} outcome={outcome} />
    </Card>
  );
}
