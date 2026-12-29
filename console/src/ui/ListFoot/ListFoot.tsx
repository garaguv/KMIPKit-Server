import { useEffect, useRef } from "react";

import { type Failure, useFailureText } from "#i18n";

import { Alert } from "../Alert/Alert";
import { Button } from "../Button/Button";
import { Text } from "../Text/Text";
import { useTexts } from "../texts";
import styles from "./ListFoot.module.css";

export interface ListFootProps {
  /** How many are shown, of all the pages that came. */
  shown: number;
  /** How many there are, if the server counted them: the `found` of the first page, as it gives it. */
  found?: { count: number; or_more: boolean } | null | undefined;
  /** Whether there is another page: the `next` of the last one is not `null`. A page may have few items, or none, and have one. */
  more: boolean;
  /** Asks for the next page, whose items go after these. */
  onMore: () => void;
  /** It is being asked for. */
  busy?: boolean | undefined;
  /** Why the next page did not come. What was shown stays. */
  error?: Failure | null | undefined;
  /** How far the server looked, when it does not look at all there is: "Looked at 100,000 lines, back to 3 May". */
  hint?: string | undefined;
  /** What to say in the place of how many are shown, where those that came are not what is seen. */
  count?: string | undefined;
}

/** Under a list that comes in pages: how many are shown, and the way to see more, or that there are no more. */
export function ListFoot({
  shown,
  found,
  more,
  onMore,
  busy = false,
  error,
  hint,
  count,
}: ListFootProps) {
  const t = useTexts();
  const say = useFailureText();
  const foot = useRef<HTMLDivElement>(null);
  const pressed = useRef(false);
  useEffect(() => {
    // The button goes away with the last page, and takes the focus of who pressed it.
    if (!more && pressed.current && document.activeElement === document.body) foot.current?.focus();
    if (!busy) pressed.current = false;
  }, [more, busy]);

  return (
    <div className={styles.foot}>
      {error !== null && error !== undefined && (
        <Alert tone="danger" title={t.listFoot.failed} announce>
          <Text>{say(error).text}</Text>
        </Alert>
      )}
      <div className={styles.line}>
        <div ref={foot} role="status" tabIndex={-1}>
          <Text size="small" muted>
            {count ?? (more ? t.listFoot.shown(shown, found ?? undefined) : t.listFoot.all(shown))}
            {hint !== undefined && ` ${hint}`}
          </Text>
        </div>
        {more && (
          <Button
            label={t.listFoot.more}
            icon="chevron-down"
            busy={busy}
            onPress={() => {
              pressed.current = true;
              onMore();
            }}
          />
        )}
      </div>
    </div>
  );
}
