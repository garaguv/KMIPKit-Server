import { useState } from "react";
import { useParams } from "react-router";

import { type KmipItem, kmipPayload, kmipSecrets, kmipText, type KmipValues } from "#lib/kmip";
import { useFailureText } from "#i18n";
import { type KmipAnswer, KmipError, useSendKmip } from "#api";
import {
  Alert,
  Arrival,
  Code,
  ConfirmDialog,
  DownloadButton,
  Form,
  KeyValueList,
  KmipFields,
  saveFile,
  Stack,
  Text,
} from "#ui";

import { Answer } from "./Answer";
import { Described, type Description, type Kmip, KmipPage, NoSuch, type Version } from "./KmipPage";
import { useTexts } from "./texts";
import { useVersion } from "./version";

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

type Result =
  /** `saved`: what it had of a secret went to a file, and is not in it. */
  { answer: KmipAnswer; saved: boolean; refused?: undefined } | { refused: KmipError };

function General({ kmip, description, version, operation }: GeneralProps) {
  const t = useTexts();
  const send = useSendKmip();
  const [value, setValue] = useState(nothing);
  const [round, setRound] = useState(0);
  const [asking, setAsking] = useState(false);
  const [result, setResult] = useState<Result>();
  const described = description.operations.find(({ name }) => name === operation);
  const { request = [], response = [], summary } = described ?? {};
  // An Import may take the place of an object, which is gone then.
  const isLast = noWayBack.has(operation) || value.ReplaceExisting === true;
  // The server lets a secret out, and which object has one nobody knows until it is here.
  const mayBeSecret = kmip.secret_material && response.some(({ tag }) => tag === null);

  async function ask() {
    setResult(undefined);
    try {
      const answer = await send(operation, value, version);
      if (mayBeSecret) saveFile(`${operation}.json`, JSON.stringify(answer.payload, null, 2));
      setResult({
        answer: mayBeSecret ? withNoSecret(description, operation, answer) : answer,
        saved: mayBeSecret,
      });
      // What was sent is not kept, nor what the controls had of it.
      setValue(nothing);
      setRound(round + 1);
    } catch (error) {
      if (!(error instanceof KmipError)) throw error;
      setResult({ refused: error });
    }
  }

  return (
    <Stack>
      {summary !== undefined && <Text fromServer>{summary}</Text>}
      <Text muted>{t.operation.asTheClient(kmip.client)}</Text>
      <Form
        key={round}
        submitLabel={t.operation.send(operation)}
        changed={Object.keys(value).length > 0}
        onSubmit={async () => {
          if (isLast || mayBeSecret) setAsking(true);
          else await ask();
        }}
      >
        {request.length === 0 && <Text muted>{t.operation.asksNothing}</Text>}
        <KmipFields kmip={description} fields={request} value={value} onChange={setValue} />
      </Form>
      <ConfirmDialog
        open={asking}
        tone="danger"
        name={kmipText(value.UniqueIdentifier) || operation}
        title={t.operation.sure(operation)}
        confirmLabel={t.operation.send(operation)}
        onConfirm={ask}
        onClose={() => {
          setAsking(false);
        }}
      >
        <Stack gap="small">
          {isLast && <Text>{t.operation.noWayBack}</Text>}
          {mayBeSecret && <Text>{t.operation.toAFile(`${operation}.json`)}</Text>}
        </Stack>
      </ConfirmDialog>
      {result?.refused !== undefined && <Refused operation={operation} error={result.refused} />}
      {result !== undefined && result.refused === undefined && (
        <>
          <Answer
            {...{ description, operation }}
            answer={result.answer}
            title={t.operation.done(operation)}
            whole
          />
          {result.saved ? (
            <Text>{t.operation.saved(`${operation}.json`)}</Text>
          ) : (
            // What is hidden in the tree is what may be a secret. The server let it come, so it is none.
            <DownloadButton
              label={t.operation.save}
              file={`${operation}.json`}
              content={JSON.stringify(result.answer.payload, null, 2)}
            />
          )}
        </>
      )}
    </Stack>
  );
}

/** Why KMIP did not do it, by its three fields. */
function Refused({ operation, error }: { operation: string; error: KmipError }) {
  const t = useTexts();
  const { text, detail } = useFailureText()(error);
  return (
    <Arrival label={t.operation.refused(operation)}>
      <Alert tone="danger" title={t.operation.refused(operation)} announce>
        <KeyValueList
          items={[
            { key: "status", label: t.operation.status, value: <Code>{error.status}</Code> },
            {
              key: "reason",
              label: t.operation.reason,
              value: (
                <Stack gap="tiny">
                  <Code>{error.code}</Code>
                  <Text>{text}</Text>
                </Stack>
              ),
            },
            {
              key: "message",
              label: t.operation.message,
              value: detail === undefined ? null : <Text fromServer>{detail}</Text>,
            },
          ]}
        />
      </Alert>
    </Arrival>
  );
}

/** The answer without what may be a secret of an object: not hidden, but gone. */
function withNoSecret(description: Description, operation: string, { payload }: KmipAnswer) {
  const secrets = kmipSecrets(description);
  const without = (items: readonly KmipItem[]): KmipItem[] =>
    items.map((item) =>
      secrets.has(item.tag)
        ? { ...item, value: "" }
        : { ...item, value: Array.isArray(item.value) ? without(item.value) : item.value },
    );
  const clean = without(payload);
  return { payload: clean, values: kmipPayload(description, operation, clean) };
}
