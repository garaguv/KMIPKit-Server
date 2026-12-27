import styles from "./Divider.module.css";

/** A line between two groups of things that are not the same thing. */
export function Divider() {
  return <hr className={styles.divider} />;
}
