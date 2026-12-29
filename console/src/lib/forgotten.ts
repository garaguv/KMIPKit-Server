const listeners = new Set<() => void>();

/**
 * Calls `listener` when whoever was here is not any more, and what is written stays for them to come back: what may be a
 * secret does not. Gives how to stop.
 */
export function whenForgotten(listener: () => void): () => void {
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}

/** Has every secret that the page has forgotten: what is in a control, and what KMIP gave. */
export function forgetSecrets() {
  listeners.forEach((listener) => {
    listener();
  });
}
