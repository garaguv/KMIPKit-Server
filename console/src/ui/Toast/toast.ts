import { createContext, use } from "react";

import type { StateTone } from "../vocabulary";

export interface ToastText {
  /** `warning` and `danger` stay until they are closed; the others go by themselves. */
  tone: Exclude<StateTone, "neutral">;
  /** What happened, in a sentence. */
  title: string;
  /** What the server says of it, as it says it. */
  detail?: string | undefined;
}

export const ToastContext = createContext<(toast: ToastText) => void>(() => {
  throw new Error("There is no ToastProvider over this component.");
});

/** Gives the function that says something once, over the page: how an action ended. */
export const useToast = () => use(ToastContext);
