import { useState } from "react";
import { useParams } from "react-router";

import { isPublic, kmipSecrets, kmipText, type KmipValue, type KmipValues } from "#lib/kmip";
import { identifierOf } from "#lib/identifier";
import { isGrave, oneWaysIn } from "#lib/oneWay";
import { useNamed } from "#i18n";
import {
  ConfirmDialog,
  Disclosure,
  DownloadButton,
  Form,
  KmipFields,
  NotTaken,
  NoWayBack,
  saveFile,
  Stack,
  Text,
} from "#ui";

import { Answer } from "./Answer";
import { Fate } from "./Fate";
import { Described, type Description, type Kmip, KmipPage, NoSuch, type Version } from "./KmipPage";
import { useTexts } from "./texts";
import { useOperation } from "./useOperation";
import { offeredIn } from "./uses";
import { useVersion, versions } from "./version";

/** Any operation, with the form that its description makes: `/kmip/operations/Query?version=2.1`. */
export function OperationScreen() {
  const t = useTexts();
  const { operation = "" } = useParams();
  const [version] = useVersion();
  return (
    <KmipPage
      title={operation}
      description={t.operation.description(version)}
      inside={[{ label: t.operations.title, to: `/kmip/operations?version=${version}` }]}
      operation={operation}
    >
      {(kmip) => (
        <>
          <NotTaken takes={{ version: versions }} />
          <Described version={version}>
            {(description) =>
              description.operations.some(({ name }) => name === operation) ? (
                <General key={operation + version} {...{ kmip, description, version, operation }} />
              ) : (
                <NoSuch
                  title={t.operation.none(operation, version)}
                  description={t.operation.noneHere}
                />
              )
            }
          </Described>
        </>
      )}
    </KmipPage>
  );
}

interface GeneralProps {
  kmip: Kmip;
  description: Description;
  version: Version;
  operation: string;
}

/**
 * What takes an object to a state from which it does not come back. It is all that is known here of any operation:
 * the description does not say it, and the rest comes from there.
 */
const noWayBack = new Set(["Deactivate", "Destroy", "Obliterate", "Revoke"]);

const nothing: KmipValues = {};

function General({ kmip, description, version, operation }: GeneralProps) {
  const t = useTexts();
  const named = useNamed();
  const [value, setValue] = useState(nothing);
  const [round, setRound] = useState(0);
  const [asking, setAsking] = useState(false);
  const described = description.operations.find(({ name }) => name === operation);
  const { request = [], response = [], summary } = described ?? {};
  const does = summary && named("kmip", operation, summary);
  // An Import may take the place of an object, which is gone then.
  const ways = oneWaysIn(description.attributes, value);
  const isLast = noWayBack.has(operation) || value.ReplaceExisting === true || ways.some(isGrave);
  // The server lets a secret out, and which object has one nobody knows until it is here.
  const mayBeSecret = kmip.secret_material && response.some(({ tag }) => tag === null);

  const { ask, outcome, wrong } = useOperation((answer) => {
    if (!mayBeSecret) return answer;
    saveFile(`${operation}.json`, JSON.stringify(answer, null, 2));
    return withNoSecret(description, operation, answer);
  });

  const { UniqueIdentifier: id } = value;
  const asked: KmipValues = {
    // What has to be there is there with nothing in it: the *Attributes* of a *Locate* that asks for all.
    ...Object.fromEntries(
      request.flatMap(({ tag, required, values: [form] }) =>
        required && tag !== null && form?.type === "Structure" ? [[tag, nothing]] : [],
      ),
    ),
    ...value,
    ...(typeof id === "string" && { UniqueIdentifier: identifierOf(id) }),
  };

  async function send() {
    if ((await ask(operation, asked, version)) === undefined) return;
    // What was sent is not kept, nor what the controls had of it.
    setValue(nothing);
    setRound(round + 1);
  }

  const needed = request.filter(({ required }) => required);
  const others = request.filter(({ required }) => !required);
  const filled = others.filter(({ tag }) => tag !== null && value[tag] !== undefined).length;
  const fields = {
    kmip: offeredIn(description, operation),
    of: `${operation}.request`,
    value,
    onChange: setValue,
  };
  return (
    <Stack>
      {does !== undefined && <Text fromServer={does === summary}>{does}</Text>}
      <Text muted>{t.operation.asTheClient(kmip.client)}</Text>
      <Form
        key={round}
        submitLabel={t.operation.send(operation)}
        errors={wrong}
        submitTone={isLast ? "danger" : undefined}
        changed={Object.keys(value).length > 0}
        onSubmit={async () => {
          if (isLast || mayBeSecret) setAsking(true);
          else await send();
        }}
      >
        {request.length === 0 && <Text muted>{t.operation.asksNothing}</Text>}
        {needed.length > 0 && <KmipFields {...fields} fields={needed} />}
        {others.length > 0 && (
          <Disclosure
            title={needed.length > 0 ? t.operation.others : t.operation.allOthers}
            description={t.operation.filled(filled, others.length)}
            open={needed.length === 0}
          >
            <KmipFields {...fields} fields={others} />
          </Disclosure>
        )}
      </Form>
      <ConfirmDialog
        open={asking}
        tone="danger"
        name={kmipText(asked.UniqueIdentifier) || operation}
        title={t.operation.sure(operation)}
        confirmLabel={t.operation.send(operation)}
        onConfirm={send}
        onClose={() => {
          setAsking(false);
        }}
      >
        <Stack gap="small">
          <NoWayBack ways={ways} />
          {isLast && ways.length === 0 && <Text>{t.operation.noWayBack}</Text>}
          {mayBeSecret && <Text>{t.operation.toAFile(`${operation}.json`)}</Text>}
        </Stack>
      </ConfirmDialog>
      <Fate operation={operation} client={kmip.client} outcome={outcome} />
      {outcome?.kind === "done" && (
        <>
          <Answer
            {...{ description, operation }}
            answer={outcome.answer}
            title={t.operation.done(operation)}
            whole
          />
          {mayBeSecret ? (
            <Text>{t.operation.saved(`${operation}.json`)}</Text>
          ) : (
            // What is hidden in the tree is what may be a secret. The server let it come, so it is none.
            <DownloadButton
              label={t.operation.save}
              file={`${operation}.json`}
              content={JSON.stringify(outcome.answer, null, 2)}
            />
          )}
        </>
      )}
    </Stack>
  );
}

/** The answer without what may be a secret of an object: not hidden, but gone. */
function withNoSecret(description: Description, operation: string, answer: KmipValues): KmipValues {
  const secrets = kmipSecrets(description, operation);
  const without = (value: KmipValue | undefined): KmipValue | undefined =>
    Array.isArray(value)
      ? (value as readonly KmipValue[]).map((it) => without(it) ?? it)
      : typeof value === "object"
        ? inside(value as KmipValues)
        : value;
  const inside = (values: KmipValues): KmipValues =>
    Object.fromEntries(
      Object.entries(values).map(([tag, value]) => [
        tag,
        isPublic(tag) ? value : secrets.has(tag) ? "" : without(value),
      ]),
    );
  return inside(answer);
}
