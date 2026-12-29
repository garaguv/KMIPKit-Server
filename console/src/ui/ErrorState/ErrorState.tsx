import { type Failure, useFailureText } from "#i18n";

import { Alert } from "../Alert/Alert";
import { Button } from "../Button/Button";
import { Code } from "../Code/Code";
import { NotYet } from "../NotYet/NotYet";
import { Stack } from "../Stack/Stack";
import { Text } from "../Text/Text";
import { useTexts } from "../texts";

export interface ErrorStateProps {
  /** What could not be done: "Could not load the objects". */
  title: string;
  error: Failure;
  /** Tries again. Without it there is nothing to do here. */
  onRetry?: (() => void) | undefined;
  /** It is being tried again. */
  busy?: boolean | undefined;
}

/** Something that could not be shown, why, and the way to try again. DataView puts it. */
export function ErrorState({ title, error, onRetry, busy }: ErrorStateProps) {
  const t = useTexts();
  const { text, detail } = useFailureText()(error);
  if (error.code === "no_such_call") return <NotYet />;
  return (
    <Alert
      tone="danger"
      title={title}
      announce
      actions={
        onRetry && (
          <Button
            label={t.errorState.tryAgain}
            icon="refresh"
            size="small"
            busy={busy}
            onPress={onRetry}
          />
        )
      }
    >
      <Stack gap="tiny">
        <Text>{text}</Text>
        {detail !== undefined && <Text fromServer>{detail}</Text>}
        {error.code !== undefined && (
          <Text size="small" muted>
            {t.errorState.code} <Code>{error.code}</Code>
          </Text>
        )}
      </Stack>
    </Alert>
  );
}
