/** How a line of the audit trail ended. */
export interface Outcome {
  /** A name that StatusBadge knows (`kind="outcome"`). `undefined`: what the line says is not how something ended. */
  name: "success" | "failed" | "unknown" | "intention" | undefined;
  /** What the server says besides, as it says it. */
  why: string | undefined;
}

/**
 * Takes apart the `outcome` of a line, which the trail has as one text: `failed: PermissionDenied`. With `null`
 * the line says what is about to be tried, and nobody knows yet how it ended.
 */
export function outcomeOf(outcome: string | null): Outcome {
  if (outcome === null) return { name: "intention", why: undefined };
  const [, name, why = ""] = /^(success|failed|unknown)\b:?\s*(.*)$/s.exec(outcome) ?? [];
  if (name === undefined) return { name, why: outcome };
  return { name: name as Outcome["name"], why: why === "" ? undefined : why };
}
