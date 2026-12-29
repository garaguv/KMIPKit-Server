import { kmipLooks } from "#lib/kmip";
import { useFailureText } from "#i18n";
import { Alert, Arrival, Code, Link, Spinner, Stack, Text } from "#ui";

import { useTexts } from "./texts";
import { isOfMode, type Outcome } from "./useOperation";

export interface FateProps {
  operation: string;
  /** Who asks, whose objects are looked at when it is not known whether there is one more. */
  client: string;
  outcome: Outcome | undefined;
  /** The part of the form where the *Block Cipher Mode* is chosen, for who lacks one. */
  modeIn?: string | undefined;
}

/** What became of an operation while there is nothing to read: it waits, KMIP refused it, it did not get there, or nobody answered. */
export function Fate({
  operation,
  client,
  outcome,
  modeIn = "CryptographicParameters",
}: FateProps) {
  const t = useTexts();
  const say = useFailureText();
  if (outcome === undefined || outcome.kind === "done") return null;
  if (outcome.kind === "waiting") return <Spinner label={t.fate.waiting} />;
  const { text, detail } = say(outcome.error);

  if (outcome.kind === "refused") {
    const title = t.fate.refused(operation);
    return (
      <Arrival label={title}>
        <Alert tone="danger" title={title} announce>
          <Stack gap="small">
            <Text>{isOfMode(outcome) ? t.fate.needsMode(modeIn) : text}</Text>
            {detail !== undefined && <Text fromServer>{detail}</Text>}
            <Text size="small" muted>
              {t.fate.status} <Code>{outcome.error.status}</Code> {t.fate.reason}{" "}
              <Code>{outcome.error.code}</Code>
            </Text>
          </Stack>
        </Alert>
      </Arrival>
    );
  }

  if (outcome.kind === "notDone") {
    const title = t.fate.notDone(operation);
    return (
      <Arrival label={title}>
        <Alert tone="danger" title={title} announce>
          <Text>{text}</Text>
          {detail !== undefined && <Text fromServer>{detail}</Text>}
        </Alert>
      </Arrival>
    );
  }

  const isSafe = kmipLooks.has(operation);
  return (
    <Arrival label={t.fate.silent}>
      <Alert
        tone="warning"
        title={t.fate.silent}
        announce
        actions={
          !isSafe && (
            <Link to={`/objects?owner=${encodeURIComponent(client)}`}>{t.fate.look(client)}</Link>
          )
        }
      >
        <Stack gap="small">
          <Text>{text}</Text>
          {detail !== undefined && <Text fromServer>{detail}</Text>}
          <Text>{isSafe ? t.fate.askAgain : t.fate.lookFirst}</Text>
        </Stack>
      </Alert>
    </Arrival>
  );
}
