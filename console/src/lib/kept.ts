/** All that the console keeps in the browser. Nothing of the server is here, nor of who uses it. */
type Name = "theme" | "language";

/** A choice of whoever uses the page: made for `useSyncExternalStore`. */
export interface Kept<Value extends string> {
  now: () => Value;
  choose: (value: Value) => void;
  /** Calls `listener` each time another is chosen. Gives how to stop. */
  subscribe: (listener: () => void) => () => void;
}

/**
 * A choice that is still there the next time. `otherwise` is that of who chose nothing yet, and `apply` puts it
 * on the page: now, and each time another is chosen.
 */
export function kept<Value extends string>(
  name: Name,
  values: readonly Value[],
  otherwise: Value,
  apply: (value: Value) => void,
): Kept<Value> {
  let now = otherwise;
  try {
    const stored = localStorage.getItem(name);
    now = values.find((value) => value === stored) ?? otherwise;
  } catch {
    // The browser keeps nothing: it is chosen until the page is closed.
  }
  apply(now);

  const listeners = new Set<() => void>();
  return {
    now: () => now,
    choose: (value) => {
      now = value;
      apply(value);
      try {
        localStorage.setItem(name, value);
      } catch {
        // As above.
      }
      listeners.forEach((listener) => {
        listener();
      });
    },
    subscribe: (listener) => {
      listeners.add(listener);
      return () => {
        listeners.delete(listener);
      };
    },
  };
}
