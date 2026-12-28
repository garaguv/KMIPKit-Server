import { useId } from "react";

import { useFormats } from "#i18n";

import { Text } from "../Text/Text";
import styles from "./Progress.module.css";

export interface ProgressProps {
  /** What is being done: "Checking the chain". */
  label: string;
  /** How much is done, if the server says it. */
  value?: number | undefined;
  /** How much there is to do, in the same unit. Without the two, it only says that it goes on. */
  max?: number | null | undefined;
  /** The same in words, or what was found so far: "12,000 of 48,213 lines". */
  hint?: string | undefined;
}

/** How far something is that takes long and was asked for. What is only coming is a DataView. */
export function Progress({ label, value, max, hint }: ProgressProps) {
  const id = useId();
  const { percent } = useFormats();
  const part =
    value === undefined || max === undefined || max === null || max <= 0
      ? undefined
      : Math.min(1, value / max);
  return (
    <div className={styles.progress}>
      <div className={styles.head}>
        <span id={id}>{label}</span>
        {/* Not 100% until it is. */}
        {part !== undefined && <span>{percent(Math.floor(part * 100) / 100)}</span>}
      </div>
      <progress aria-labelledby={id} value={part} className={styles.bar} />
      {hint !== undefined && (
        <Text size="small" muted>
          {hint}
        </Text>
      )}
    </div>
  );
}
