import { classes } from "../classes";
import { mark } from "./mark";
import styles from "./Logo.module.css";

export interface LogoProps {
  /** The name the server gives itself: each vendor has its own. Without it, the mark alone. */
  product?: string | undefined;
  /** `large` has the name under the mark, for the page where one signs in; where there is no room it is as `medium`. */
  size?: "small" | "medium" | "large" | undefined;
}

/** The mark of the console and the name of the product. */
export function Logo({ product = "", size = "medium" }: LogoProps) {
  return (
    <p className={classes(styles.logo, styles[size])}>
      <svg aria-hidden viewBox="0 0 16 16" className={styles.mark}>
        <path d={mark.drawing} transform={mark.turned} />
      </svg>
      {product !== "" && (
        <span className={styles.name} title={product}>
          {product}
        </span>
      )}
    </p>
  );
}
