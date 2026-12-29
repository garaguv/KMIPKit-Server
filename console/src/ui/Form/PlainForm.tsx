import { type ReactNode, useEffect, useRef, useState } from "react";

import { useFailureText } from "#i18n";

import { Alert } from "../Alert/Alert";
import { Button } from "../Button/Button";
import { classes } from "../classes";
import { Text } from "../Text/Text";
import { openAround } from "./findings";
import styles from "./Form.module.css";

export interface PlainFormProps {
  /** The text of the button that sends it, with a verb. */
  submitLabel: string;
  submitTone?: "accent" | "danger" | undefined;
  submitDisabled?: boolean | undefined;
  /** While the promise it gives is pending the button is busy. If it fails, why is under the form. */
  onSubmit: (() => void) | (() => Promise<unknown>);
  /** Other buttons, before the one that sends it: "Cancel". */
  actions?: ReactNode;
  /**
   * It has more than a screen: its buttons, and why it failed, go before what is inside, and in a wide window the
   * buttons stay in sight.
   */
  long?: boolean | undefined;
  /** There is nothing to send yet: it has no button that sends, and `actions` says why. The place of the buttons stays. */
  idle?: boolean | undefined;
  children?: ReactNode;
}

/** The form of ConfirmDialog, and what Form is made of. Only for ui/. */
export function PlainForm({
  submitLabel,
  submitTone = "accent",
  submitDisabled = false,
  onSubmit,
  actions,
  long = false,
  idle = false,
  children,
}: PlainFormProps) {
  const [pending, setPending] = useState(false);
  const [failed, setFailed] = useState<{ error: unknown }>();
  const say = useFailureText();
  const failure = failed && say(failed.error);
  const why = useRef<HTMLDivElement>(null);

  // Whoever sent it may be far below what says why, or see only as far as the button.
  useEffect(() => {
    if (failed === undefined) return;
    if (long) why.current?.focus();
    why.current?.scrollIntoView({ block: "nearest" });
  }, [long, failed]);

  async function send() {
    setPending(true);
    setFailed(undefined);
    try {
      await onSubmit();
    } catch (error) {
      setFailed({ error });
    } finally {
      setPending(false);
    }
  }

  const said = failure !== undefined && (
    <div ref={why} tabIndex={long ? -1 : undefined}>
      <Alert tone="danger" title={failure.text} announce>
        {failure.detail !== undefined && <Text fromServer>{failure.detail}</Text>}
      </Alert>
    </div>
  );
  const buttons = (
    <div className={styles.actions}>
      {actions}
      {!idle && (
        <Button
          submit
          label={submitLabel}
          tone={submitTone}
          busy={pending}
          disabled={submitDisabled}
        />
      )}
    </div>
  );

  return (
    <form
      className={classes(styles.form, long && styles.long)}
      onSubmit={(event) => {
        event.preventDefault();
        if (!pending && !idle) void send();
      }}
      // The browser says what is wrong beside its control, and cannot if that is in a closed part.
      onInvalidCapture={(event) => {
        // It says the first, and one part of Panes is seen at a time.
        const first = event.currentTarget.querySelector(":is(input, select, textarea):invalid");
        if (first !== null && first === event.target) openAround(first);
      }}
    >
      {long && buttons}
      {long && said}
      {children}
      {!long && said}
      {!long && buttons}
    </form>
  );
}
