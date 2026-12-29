import { useEffect, useState } from "react";

import { IconButton } from "../IconButton/IconButton";
import { useTexts } from "../texts";
import styles from "./Live.module.css";

export interface LiveProps {
  /**
   * What the hook of #api gives of a list that is brought up to date by itself. `failing` is that the server does not
   * answer, and is asked less often; `long`, that more is shown than is asked for at once.
   */
  live: {
    /** When it was last brought, as `Date.now()` says it. */
    at: number;
    state: "on" | "paused" | "failing" | "long";
    onPause: (paused: boolean) => void;
  };
  /** The list: to bring it now. */
  answer: { isFetching: boolean; refetch: () => unknown };
}

/** How old a list is that is brought up to date by itself, with how to stop it and how to bring it now. */
export function Live({ live: { at, state, onPause }, answer }: LiveProps) {
  const t = useTexts();
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const clock = setInterval(() => {
      setNow(Date.now());
    }, 1000);
    return () => {
      clearInterval(clock);
    };
  }, []);
  const seconds = Math.max(0, Math.round((now - at) / 1000));
  const isPaused = state === "paused";
  return (
    <div className={styles.live}>
      {/* It changes each second: a screen reader reads it if one goes there, and it does not speak. */}
      <span className={styles.age}>
        {at > 0 && t.live.updated(seconds)}
        {state !== "on" && ` ${t.live.states[state]}`}
      </span>
      {state !== "long" && (
        <IconButton
          icon={isPaused ? "play" : "pause"}
          size="small"
          label={isPaused ? t.live.goOn : t.live.pause}
          onPress={() => {
            onPause(!isPaused);
          }}
        />
      )}
      <IconButton
        icon="refresh"
        size="small"
        label={t.refresh}
        onPress={() => {
          if (!answer.isFetching) answer.refetch();
        }}
      />
    </div>
  );
}
