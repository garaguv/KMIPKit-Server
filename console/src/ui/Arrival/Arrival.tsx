import { type ReactNode, useEffect, useRef } from "react";

import arrival from "../arrived.module.css";

export interface ArrivalProps {
  /** What came, as a screen reader says it: "The key is made". */
  label: string;
  children: ReactNode;
}

/**
 * What comes under a form because it was sent: an answer, or why there is none. When it is drawn it is brought into
 * view and takes the focus, because whoever sent the form may see nothing else change.
 */
export function Arrival({ label, children }: ArrivalProps) {
  const here = useRef<HTMLDivElement>(null);
  useEffect(() => {
    here.current?.focus({ preventScroll: true });
    // `nearest` shows it whole if it fits, and its beginning if it does not.
    here.current?.scrollIntoView({ block: "nearest" });
  }, []);
  return (
    <div ref={here} role="group" aria-label={label} tabIndex={-1} className={arrival.arrived}>
      {children}
    </div>
  );
}
