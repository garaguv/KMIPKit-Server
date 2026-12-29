import type { OneWay } from "#lib/oneWay";

import { Alert } from "../Alert/Alert";
import { useTexts } from "../texts";

export interface NoWayBackProps {
  /** What cannot be undone, as `oneWaysIn` of #lib/oneWay finds it. */
  ways: readonly OneWay[];
}

/** That to write an attribute ends or limits an object for ever, before it is done. */
export function NoWayBack({ ways }: NoWayBackProps) {
  const t = useTexts();
  return ways.map((way) => <Alert key={way} tone="warning" title={t.noWayBack[way]} />);
}
