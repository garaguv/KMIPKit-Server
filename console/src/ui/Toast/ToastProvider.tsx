import { type ReactNode, useCallback, useEffect, useEffectEvent, useRef, useState } from "react";

import { Alert } from "../Alert/Alert";
import { IconButton } from "../IconButton/IconButton";
import { Text } from "../Text/Text";
import { useTexts } from "../texts";
import { ToastContext, type ToastText } from "./toast";
import styles from "./Toast.module.css";

/** Long enough to read a sentence twice. */
const seconds = 8;

export interface ToastProviderProps {
  children: ReactNode;
}

/** The place of the toasts. src/app/ has the one there is; to say something, `useToast`. */
export function ToastProvider({ children }: ToastProviderProps) {
  const t = useTexts();
  const [toasts, setToasts] = useState<(ToastText & { id: number })[]>([]);
  const next = useRef(0);
  const say = useCallback((toast: ToastText) => {
    const id = next.current++;
    setToasts((before) => [...before, { ...toast, id }]);
  }, []);
  return (
    <ToastContext value={say}>
      {children}
      {/* Always in the page: a screen reader says what is added to it, and does not take the focus. */}
      <div role="log" aria-label={t.messages} className={styles.toasts}>
        {toasts.map(({ id, ...toast }) => (
          <Toast
            key={id}
            {...toast}
            onClose={() => {
              setToasts((before) => before.filter((it) => it.id !== id));
            }}
          />
        ))}
      </div>
    </ToastContext>
  );
}

function Toast({ tone, title, detail, onClose }: ToastText & { onClose: () => void }) {
  const t = useTexts();
  const stays = tone === "warning" || tone === "danger";
  const place = useRef<HTMLDivElement>(null);
  const close = useEffectEvent(onClose);
  useEffect(() => {
    if (stays) return undefined;
    const timer = setInterval(() => {
      // Whoever is reading it, with the mouse over it or the focus in it, has all the time.
      if (place.current?.matches(":hover, :focus-within") !== true) close();
    }, seconds * 1000);
    return () => {
      clearInterval(timer);
    };
  }, [stays]);
  return (
    <div ref={place} className={styles.toast}>
      <Alert
        tone={tone}
        title={title}
        actions={<IconButton icon="close" label={t.close} size="small" onPress={onClose} />}
      >
        {detail !== undefined && <Text fromServer>{detail}</Text>}
      </Alert>
    </div>
  );
}
