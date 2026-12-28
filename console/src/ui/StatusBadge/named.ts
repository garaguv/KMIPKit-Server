import type { StateTone } from "../vocabulary";

/** The tone of each state that has a name. Its word is in the names of `#i18n`, under the same two. */
export const named = {
  backend: { ok: "success", settling: "info", degraded: "warning", down: "danger" },
  node: { serving: "success", degraded: "warning", not_serving: "danger" },
  outcome: { success: "success", failed: "danger", unknown: "warning", intention: "neutral" },
  run: {
    never: "neutral",
    running: "info",
    done: "success",
    failed: "danger",
    stopped: "warning",
  },
  state: {
    PreActive: "neutral",
    Active: "success",
    Deactivated: "neutral",
    Compromised: "danger",
    Destroyed: "neutral",
    DestroyedCompromised: "danger",
  },
  verification: {
    never: "neutral",
    running: "info",
    fits: "success",
    broken: "danger",
    unread: "warning",
  },
} satisfies Record<string, Record<string, StateTone>>;

export type NamedState = keyof typeof named;

export const tones = (kind: NamedState): Partial<Record<string, StateTone>> => named[kind];
