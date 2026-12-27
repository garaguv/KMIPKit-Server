import { catalogue } from "./catalogue";
import { useNamed } from "./names";
import { en } from "./texts.en";
import { es } from "./texts.es";

const useTexts = catalogue({ en, es });

/** What went wrong. An ApiError is one, with the `code` that the server gives; an Error of a program has none. */
export type Failure = Error & {
  code?: string | undefined;
  /** Seconds. */
  retryAfter?: number | undefined;
};

export interface FailureText {
  /** What to say, in the language of the page if the code is known. */
  text: string;
  /** Besides, what the server says of this time, as it says it: in English. */
  detail?: string | undefined;
}

/** The codes whose `detail` says the same as the text. */
const saidWhole = new Set(["not_signed_in", "too_many_attempts", "wrong_user_or_password"]);

/** Gives the function that says a failure: the one way of doing it, for the components and the screens. */
export function useFailureText(): (failure: unknown) => FailureText {
  const t = useTexts();
  const named = useNamed();
  return (failure) => {
    if (!(failure instanceof Error)) return { text: String(failure) };
    const { code, retryAfter, message } = failure as Failure;
    if (code === undefined) return { text: message };
    const text = named("error", code, message === "" ? code : message);
    return {
      text: retryAfter === undefined ? text : `${text} ${t.tryAgainIn(retryAfter)}`,
      detail: text === message || message === "" || saidWhole.has(code) ? undefined : message,
    };
  };
}
