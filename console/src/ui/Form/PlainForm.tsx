import { type ReactNode, useEffect, useRef, useState } from "react";

import { type Failure, useFailureText } from "#i18n";

import { Alert } from "../Alert/Alert";
import arrival from "../arrived.module.css";
import { Button } from "../Button/Button";
import { classes } from "../classes";
import { afterWriting, type Refused, refusedIn } from "../Field/refused";
import { Text } from "../Text/Text";
import { useTexts } from "../texts";
import { openAround } from "./findings";
import styles from "./Form.module.css";

export interface PlainFormProps {
  /** The text of the button that sends it, with a verb. */
  submitLabel: string;
  submitTone?: "accent" | "danger" | undefined;
  submitDisabled?: boolean | undefined;
  /** What it asked for goes on after it was sent: the button waits, and keeps the focus. */
  busy?: boolean | undefined;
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

/** Takes the focus to a control that is wrong, though it is in a closed part. */
function goToControl({ control }: Refused) {
  openAround(control);
  control.focus({ preventScroll: true });
  control.scrollIntoView({ block: "center" });
}

/** The form of ConfirmDialog, and what Form is made of. Only for ui/. */
export function PlainForm({
  submitLabel,
  submitTone = "accent",
  submitDisabled = false,
  busy = false,
  onSubmit,
  actions,
  long = false,
  idle = false,
  children,
}: PlainFormProps) {
  const [pending, setPending] = useState(false);
  const [failed, setFailed] = useState<{ error: unknown }>();
  /** What it could not be sent with: one alone is said at its control, where the focus goes. */
  const [refused, setRefused] = useState<readonly Refused[]>([]);
  const summary = useRef<HTMLDivElement>(null);
  const [sent, setSent] = useState(0);
  const t = useTexts();
  const say = useFailureText();
  const failure = failed && say(failed.error);
  const isNotYet =
    failed?.error instanceof Error && (failed.error as Failure).code === "no_such_call";
  const why = useRef<HTMLDivElement>(null);

  // Whoever sent it may be far below what says why, or see only as far as the button.
  useEffect(() => {
    if (failed === undefined) return;
    if (long) why.current?.focus();
    why.current?.scrollIntoView({ block: "nearest" });
  }, [long, failed]);

  useEffect(() => {
    // It is there only if there are several.
    if (sent > 0) summary.current?.focus();
  }, [sent]);

  // What is mended goes away from the summary, once its control has what was written.
  useEffect(() => {
    if (refused.length === 0) return;
    return afterWriting(() => {
      const left = refused.filter(({ control }) => control.isConnected && !control.validity.valid);
      if (left.length < refused.length) setRefused(left);
    });
  }, [refused]);

  /** Whether it can be sent. If not, it takes whoever sent it to why. */
  function look(form: HTMLFormElement): boolean {
    const wrong = refusedIn(form, t.form.missing);
    setRefused(wrong.length > 1 ? wrong : []);
    if (wrong.length > 1) setSent(sent + 1);
    // Each control says its own.
    form.checkValidity();
    const [first] = wrong;
    if (first !== undefined && wrong.length === 1) goToControl(first);
    return first === undefined;
  }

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
    <div ref={why} tabIndex={long ? -1 : undefined} className={arrival.arrived}>
      <Alert tone={isNotYet ? "info" : "danger"} title={failure.text} announce>
        {failure.detail !== undefined && !isNotYet && <Text fromServer>{failure.detail}</Text>}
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
          busy={pending || busy}
          disabled={submitDisabled}
        />
      )}
    </div>
  );

  return (
    <form
      className={classes(styles.form, long && styles.long)}
      // The page says what the browser finds, all of it and in its language.
      noValidate
      onSubmit={(event) => {
        event.preventDefault();
        if (!pending && !busy && !idle && look(event.currentTarget)) void send();
      }}
    >
      {refused.length > 0 && (
        <div ref={summary} tabIndex={-1} className={arrival.arrived}>
          <Alert tone="danger" title={t.form.errors(refused.length)}>
            <ul className={styles.findings}>
              {refused.map((it) => (
                <li key={it.label}>
                  <button
                    type="button"
                    className={styles.place}
                    onClick={() => {
                      goToControl(it);
                    }}
                  >
                    {it.label}
                  </button>{" "}
                  <Text inline>{it.why}</Text>
                </li>
              ))}
            </ul>
          </Alert>
        </div>
      )}
      {long && buttons}
      {long && said}
      {children}
      {!long && said}
      {!long && buttons}
    </form>
  );
}
