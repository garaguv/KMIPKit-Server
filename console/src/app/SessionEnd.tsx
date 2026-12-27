import { useEffect, useRef } from "react";

import type { Session } from "#api";
import { useToast } from "#ui";

import { useTexts } from "./texts";

/** When to say it: the server is asked every minute, so there is at least one left. */
const little = 120;

/** Says, once, that the session is about to end. Any use of the page prolongs it, but not its longest life. */
export function SessionEnd({ left }: { left: Session["ends_in"] }) {
  const t = useTexts();
  const toast = useToast();
  const said = useRef(false);
  const { idle_seconds: idle, longest_seconds: longest } = left;
  useEffect(() => {
    if (Math.min(idle, longest) > little) {
      said.current = false;
      return;
    }
    if (said.current) return;
    said.current = true;
    toast({
      tone: "warning",
      title: idle < longest ? t.sessionEnds.idle(idle) : t.sessionEnds.longest(longest),
    });
  }, [idle, longest, toast, t]);
  return null;
}
