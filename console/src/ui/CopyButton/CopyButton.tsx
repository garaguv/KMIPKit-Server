import { useEffect, useState } from "react";

import { IconButton } from "../IconButton/IconButton";
import { useTexts } from "../texts";
import { useToast } from "../Toast/toast";

export interface CopyButtonProps {
  /** What it copies, with a verb: "Copy the change". */
  label: string;
  /** What is copied, as it is. */
  text: string;
}

/** For how long it says that it copied, in milliseconds. */
const said = 3000;

/** The one way of copying something. It says that it did, or that the browser does not let it. */
export function CopyButton({ label, text }: CopyButtonProps) {
  const t = useTexts();
  const toast = useToast();
  const [copied, setCopied] = useState(false);
  useEffect(() => {
    if (!copied) return undefined;
    const timer = setTimeout(() => {
      setCopied(false);
    }, said);
    return () => {
      clearTimeout(timer);
    };
  }, [copied]);

  async function copy() {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
    } catch {
      toast({ tone: "warning", title: t.copyButton.refused });
    }
  }

  return (
    // It has the focus, so a screen reader says its new name.
    <IconButton
      icon={copied ? "check" : "copy"}
      label={copied ? t.copyButton.copied : label}
      size="small"
      onPress={() => {
        void copy();
      }}
    />
  );
}
