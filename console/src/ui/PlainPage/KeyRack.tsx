import { drawingOf } from "../KeyMark/blade";
import styles from "./KeyRack.module.css";

const [columns, rows] = [12, 8];
/**
 * The hooks of the cabinet, row by row. They are no keys of the server, which says nothing before one signs in. Some
 * are out, and some are of steel: the numbers have no factor of the columns, so that they do not fall in a line.
 */
const hooks = Array.from({ length: columns * rows }, (_, at) => ({
  at,
  x: 22 + (at % columns) * 44,
  y: 24 + Math.floor(at / columns) * 74,
  isOut: at % 17 === 14,
  isSteel: at % 19 === 5,
}));

/** From the top, and as large as to leave nothing empty. */
const filled = "xMidYMin slice";

/**
 * A cabinet of keys, hung by the hand, that fills its half whatever its shape: what does not fit goes on out of it, at the
 * sides and under. Only a drawing, for the page where one signs in.
 */
export function KeyRack() {
  return (
    <div className={styles.cabinet}>
      <svg aria-hidden viewBox="0 0 528 592" preserveAspectRatio={filled} className={styles.rack}>
        {Array.from({ length: rows }, (_, row) => (
          <path key={row} d={`M0 ${20 + row * 74}H528`} className={styles.bar} />
        ))}
        {hooks.map(({ at, x, y, isOut, isSteel }) => (
          <g key={at}>
            {!isOut && (
              // The hole of the hand, which is in the drawing at 5.2 and 8, is on the hook.
              <path
                d={drawingOf(`hook ${at}`)}
                transform={`translate(${x + 8 * 1.2} ${y - 5.2 * 1.2}) rotate(90) scale(1.2)`}
                className={isSteel ? styles.steel : styles.brass}
              />
            )}
            <path d={`M${x} ${y - 4}v4`} className={styles.hook} />
          </g>
        ))}
      </svg>
    </div>
  );
}
