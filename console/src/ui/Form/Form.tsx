import { type ReactNode, useState } from "react";

import { Alert } from "../Alert/Alert";
import { Button } from "../Button/Button";
import styles from "./Form.module.css";

export interface FormProps {
  /** The text of the button that sends it, with a verb. */
  submitLabel: string;
  submitTone?: "accent" | "danger" | undefined;
  submitDisabled?: boolean | undefined;
  /** While the promise it gives is pending the button is busy. If it fails, its message is under the form. */
  onSubmit: () => void | Promise<void>;
  /** Other buttons, before the one that sends it: "Cancel". */
  actions?: ReactNode;
  children?: ReactNode;
}

/** Controls that are sent together, with the button or with Enter. */
export function Form({
  submitLabel,
  submitTone = "accent",
  submitDisabled = false,
  onSubmit,
  actions,
  children,
}: FormProps) {
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<string>();

  async function send() {
    setPending(true);
    setError(undefined);
    try {
      await onSubmit();
    } catch (failure) {
      setError(failure instanceof Error ? failure.message : String(failure));
    } finally {
      setPending(false);
    }
  }

  return (
    <form
      className={styles.form}
      onSubmit={(event) => {
        event.preventDefault();
        if (!pending) void send();
      }}
    >
      {children}
      {error !== undefined && <Alert tone="danger" title={error} announce />}
      <div className={styles.actions}>
        {actions}
        <Button
          submit
          label={submitLabel}
          tone={submitTone}
          busy={pending}
          disabled={submitDisabled}
        />
      </div>
    </form>
  );
}
