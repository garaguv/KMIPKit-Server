import { Alert } from "../Alert/Alert";
import { Button } from "../Button/Button";
import { Code } from "../Code/Code";
import { Stack } from "../Stack/Stack";
import { Text } from "../Text/Text";

/** What went wrong. An ApiError is one, with its code. */
export type Failure = Error & { code?: string | undefined };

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
  return (
    <Alert
      tone="danger"
      title={title}
      announce
      actions={
        onRetry && (
          <Button label="Try again" icon="refresh" size="small" busy={busy} onPress={onRetry} />
        )
      }
    >
      <Stack gap="tiny">
        <Text>{error.message}</Text>
        {error.code !== undefined && (
          <Text size="small" muted>
            Code: <Code>{error.code}</Code>
          </Text>
        )}
      </Stack>
    </Alert>
  );
}
