import { type ReactNode, useEffect, useRef, useState } from "react";

import { Button } from "../Button/Button";
import { Dialog } from "../Dialog/Dialog";
import { Form } from "../Form/Form";
import { TextInput } from "../TextInput/TextInput";
import { useToast } from "../Toast/toast";

export type ConfirmDialogProps = {
  /** It stays in the page while it is closed, so that the focus goes back to what opened it. */
  open: boolean;
  onClose: () => void;
  /** What is going to be done, as a question: "Destroy this key?" */
  title: string;
  /** What happens if it is done, and whether it can be undone. */
  children: ReactNode;
  /** What the button does, with a verb: "Destroy". */
  confirmLabel: string;
  /** Does it. The dialog closes when it ends well; if it fails, it says why and stays. Closed before the end, a toast says it. */
  onConfirm: () => void | Promise<void>;
} & (
  | { tone?: "accent" | undefined; name?: undefined }
  /** What destroys or opens something asks to type its name. */
  | { tone: "danger"; name: string }
);

/** The one way of asking before something is done. */
export function ConfirmDialog({ open, onClose, title, ...question }: ConfirmDialogProps) {
  return (
    <Dialog open={open} onClose={onClose} title={title}>
      <Question onClose={onClose} title={title} {...question} />
    </Dialog>
  );
}

/** Apart, so that what was typed is forgotten each time it is closed. */
function Question({
  onClose,
  title,
  children,
  confirmLabel,
  onConfirm,
  tone = "accent",
  name,
}: Omit<ConfirmDialogProps, "open" | "tone" | "name"> & {
  tone?: "accent" | "danger" | undefined;
  name?: string | undefined;
}) {
  const [typed, setTyped] = useState("");
  const toast = useToast();
  const here = useRef(false);
  useEffect(() => {
    here.current = true;
    return () => {
      here.current = false;
    };
  }, []);

  async function confirm() {
    try {
      await onConfirm();
    } catch (error) {
      if (!here.current) {
        const why = error instanceof Error ? error.message : String(error);
        toast({ tone: "danger", title: `${title} It was not done: ${why}` });
      }
      throw error;
    }
    if (here.current) onClose();
  }

  return (
    <Form
      submitLabel={confirmLabel}
      submitTone={tone}
      submitDisabled={name !== undefined && typed !== name}
      actions={<Button label="Cancel" onPress={onClose} />}
      onSubmit={confirm}
    >
      {children}
      {name !== undefined && (
        <TextInput
          label={`Type ${name} to go on`}
          code
          required
          value={typed}
          onChange={setTyped}
        />
      )}
    </Form>
  );
}
