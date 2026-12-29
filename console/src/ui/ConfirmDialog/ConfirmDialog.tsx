import { type ReactNode, useEffect, useRef, useState } from "react";

import { canBeTyped } from "#lib/visible";
import { useFailureText } from "#i18n";

import { Button } from "../Button/Button";
import { Dialog } from "../Dialog/Dialog";
import { PlainForm } from "../Form/PlainForm";
import { useTexts } from "../texts";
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
  onConfirm: (() => void) | (() => Promise<unknown>);
  /** The identifier of what is named: its end is typed when the name is one that nobody can type. */
  id?: string | undefined;
} & (
  | { tone?: "accent" | undefined; name?: undefined }
  /** What destroys nothing and cannot be undone either asks to type a name too. */
  | { tone: "accent"; name: string }
  /** What destroys or opens something is red, and asks to type its name. */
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
  id = "",
}: Omit<ConfirmDialogProps, "open" | "tone" | "name"> & {
  tone?: "accent" | "danger" | undefined;
  name?: string | undefined;
}) {
  const t = useTexts();
  const say = useFailureText();
  const [typed, setTyped] = useState("");
  /** What is asked for is what is seen: of a name with something that is not, the end of its identifier or what is done. */
  const isName = name !== undefined && canBeTyped(name);
  const end = canBeTyped(id) ? id.slice(-8) : undefined;
  const asked = name === undefined ? undefined : isName ? name : (end ?? confirmLabel);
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
        const { text, detail } = say(error);
        toast({ tone: "danger", title: t.confirmDialog.failed(title, text), detail });
      }
      throw error;
    }
    if (here.current) onClose();
  }

  return (
    <PlainForm
      submitLabel={confirmLabel}
      submitTone={tone}
      submitDisabled={
        // The same letters may be written by the keyboard in another way than in the name.
        asked !== undefined && typed.normalize("NFC") !== asked.normalize("NFC")
      }
      actions={<Button label={t.confirmDialog.cancel} onPress={onClose} />}
      onSubmit={confirm}
    >
      {children}
      {asked !== undefined && (
        <TextInput
          label={
            isName || end === undefined
              ? t.confirmDialog.type(asked)
              : t.confirmDialog.typeEnd(asked)
          }
          code
          required
          value={typed}
          onChange={setTyped}
        />
      )}
    </PlainForm>
  );
}
