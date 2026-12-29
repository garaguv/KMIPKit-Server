import { createContext, type ReactNode, use } from "react";

import type { Sentence } from "#lib/sentence";

/** Something the server says of a place of what was sent: `Finding` in the contract. */
export interface Finding {
  /** The place, as the server writes it: `clients[1].name`. `null` if it is of the whole. */
  path: string | null;
  why: Sentence;
}

/** What is asked with ConfirmDialog before something is changed in a form. */
export interface Question {
  title: string;
  /** What happens if it is done. */
  children: ReactNode;
  confirmLabel: string;
  /** Does it, once the dialog is closed. */
  onConfirm: () => void;
}

export interface FormContextValue {
  /** What the server found wrong, but what was forgotten. */
  errors: readonly Finding[];
  /** What was said of a list is no longer of the same items: one was put, taken out or moved. */
  forget: (path: string) => void;
  /** Asks something outside of the <form>: the dialog has one of its own. */
  ask: (question: Question) => void;
}

export const FormContext = createContext<FormContextValue>({
  errors: [],
  forget: () => undefined,
  ask: () => {
    throw new Error("There is no Form over this component.");
  },
});

/** Whether a place is another one, or is inside of it: `clients[1].name` in `clients[1]`, and not in `clients[10]`. */
export const isIn = (path: string, place: string) =>
  path.startsWith(place) && ["", ".", "["].includes(path.charAt(place.length));

/** What the server found wrong in a place, or inside of it. */
export function useErrorsIn(path: string | undefined): readonly Finding[] {
  const { errors } = use(FormContext);
  return path === undefined ? [] : errors.filter((it) => it.path !== null && isIn(it.path, path));
}

/** What a call that failed says of each place: `errors` in its problem, which ApiError keeps whole. */
export function errorsOf(failure: unknown): readonly Finding[] {
  if (!(failure instanceof Error)) return [];
  const { problem } = failure as { problem?: { errors?: readonly Finding[] } };
  return problem?.errors ?? [];
}

/** Opens a closed part, and those that it or anything else is inside of: what is in one cannot have the focus. */
export function openAround(element: Element) {
  for (let at: Element | null = element; at !== null; at = at.parentElement) {
    if (at instanceof HTMLDetailsElement) at.open = true;
  }
}

/**
 * Takes the focus to what has a place, or to the nearest thing around it that has one, and opens what is closed on
 * the way. The one way of going to a place: that of Form and of GoTo.
 */
export function goTo(around: ParentNode, path: string) {
  const [place] = Array.from(around.querySelectorAll<HTMLElement>("[data-path]"))
    .filter((it) => isIn(path, it.dataset.path ?? ""))
    .sort((one, other) => (other.dataset.path ?? "").length - (one.dataset.path ?? "").length);
  if (place === undefined) return;
  const part = place.closest("details");
  if (part !== null && !part.open && part.childElementCount === 1) {
    // It was never opened: its inside, where the place may be, is drawn after the browser says that it is open.
    new MutationObserver((_, drawn) => {
      drawn.disconnect();
      goTo(around, path);
    }).observe(part, { childList: true });
  }
  openAround(place);
  place.focus({ preventScroll: true });
  // In the middle, with what is around it; or from its beginning, if it is higher than the window.
  const fits = place.getBoundingClientRect().height < window.innerHeight;
  place.scrollIntoView({ block: fits ? "center" : "start" });
}
