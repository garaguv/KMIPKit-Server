import { useState } from "react";

/**
 * What is written in a control whose value is not its text. It stays as it was written while the value is the
 * one it gave, or the one it did not change for being wrong; and it is written again, with `write`, when the
 * value is changed from outside.
 */
export function useDraft<Value, Draft>(value: Value, write: (value: Value) => Draft) {
  const [kept, setKept] = useState(() => ({ draft: write(value), value }));
  const now = Object.is(kept.value, value) ? kept : { draft: write(value), value };
  if (now !== kept) setKept(now);
  const setDraft = (draft: Draft, given: Value) => {
    setKept({ draft, value: given });
  };
  return [now.draft, setDraft] as const;
}
