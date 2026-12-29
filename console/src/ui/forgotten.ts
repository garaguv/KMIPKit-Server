import { useEffect, useEffectEvent } from "react";

import { whenForgotten } from "#lib/forgotten";

/** For what may be a secret: empties it when whoever wrote it is not here any more. */
export function useForgotten(empty: () => void) {
  const now = useEffectEvent(empty);
  useEffect(
    () =>
      whenForgotten(() => {
        now();
      }),
    [],
  );
}
