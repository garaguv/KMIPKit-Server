import { type RefObject, useEffect, useRef } from "react";
import { useBlocker } from "react-router";

import { ConfirmDialog } from "../ConfirmDialog/ConfirmDialog";
import { Text } from "../Text/Text";
import { useTexts } from "../texts";

/**
 * Whether some Form has something that is not saved, for what takes the whole page away and is no address: signing out. It
 * asks what the browser asks before it closes the window.
 */
export function hasUnsaved(): boolean {
  const leaving = new Event("beforeunload", { cancelable: true });
  window.dispatchEvent(leaving);
  return leaving.defaultPrevented;
}

/** Asks before the page goes to another with what was changed and not sent. Only for Form. */
export function LeaveGuard({ sending }: { sending: RefObject<boolean> }) {
  const t = useTexts();
  const sure = useRef(false);
  // What is being sent may go to another page when it ends.
  const blocker = useBlocker(
    ({ currentLocation, nextLocation }) =>
      !sending.current && currentLocation.pathname !== nextLocation.pathname,
  );
  // To close the window or to load the page again: the browser asks, with its own words.
  useEffect(() => {
    const ask = (event: BeforeUnloadEvent) => {
      event.preventDefault();
    };
    window.addEventListener("beforeunload", ask);
    return () => {
      window.removeEventListener("beforeunload", ask);
    };
  }, []);
  return (
    <ConfirmDialog
      open={blocker.state === "blocked"}
      title={t.form.leave.title}
      confirmLabel={t.form.leave.confirm}
      onConfirm={() => {
        sure.current = true;
      }}
      onClose={() => {
        if (blocker.state !== "blocked") return;
        if (sure.current) blocker.proceed();
        else blocker.reset();
      }}
    >
      <Text>{t.form.leave.lost}</Text>
    </ConfirmDialog>
  );
}
