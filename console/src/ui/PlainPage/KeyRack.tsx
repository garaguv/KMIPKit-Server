import { drawingOf } from "../KeyMark/blade";
import styles from "./KeyRack.module.css";

/** The hooks of the cabinet, row by row. They are no keys of the server, which says nothing before one signs in. */
const hooks = Array.from({ length: 24 }, (_, at) => ({
  at,
  x: 34 + (at % 6) * 44,
  y: 24 + Math.floor(at / 6) * 74,
}));
/** Two are out, and two are of steel. */
const out = new Set([9, 16]);
const steel = new Set([4, 19]);

/** A cabinet of keys, hung by the hand. Only a drawing, for the page where one signs in. */
export function KeyRack() {
  return (
    <div className={styles.cabinet}>
      <svg aria-hidden viewBox="0 0 288 312" className={styles.rack}>
        {[0, 1, 2, 3].map((row) => (
          <path key={row} d={`M12 ${20 + row * 74}H276`} className={styles.bar} />
        ))}
        {hooks.map(({ at, x, y }) => (
          <g key={at}>
            {!out.has(at) && (
              // The hole of the hand, which is in the drawing at 5.2 and 8, is on the hook.
              <path
                d={drawingOf(`hook ${at}`)}
                transform={`translate(${x + 8 * 1.2} ${y - 5.2 * 1.2}) rotate(90) scale(1.2)`}
                className={steel.has(at) ? styles.steel : styles.brass}
              />
            )}
            <path d={`M${x} ${y - 4}v4`} className={styles.hook} />
          </g>
        ))}
      </svg>
    </div>
  );
}
