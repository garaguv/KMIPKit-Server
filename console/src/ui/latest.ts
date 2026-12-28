import { useLayoutEffect, useRef } from "react";

/**
 * For what ends later than it was asked: calls the function that was given the last time, because that of the
 * moment it was asked knows only the values of then. When the component is gone it does nothing.
 */
export function useLatest<Given extends unknown[]>(call: (...given: Given) => void) {
  const latest = useRef<typeof call>(undefined);
  useLayoutEffect(() => {
    latest.current = call;
    return () => {
      latest.current = undefined;
    };
  });
  return (...given: Given) => {
    latest.current?.(...given);
  };
}
