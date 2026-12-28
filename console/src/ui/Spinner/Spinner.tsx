import { Icon } from "../Icon/Icon";
import styles from "./Spinner.module.css";

export interface SpinnerProps {
  /** What is being waited for: "Looking for who you are". */
  label: string;
}

/** Something is being done and nobody knows how it will look. A view of data that is coming is a DataView. */
export function Spinner({ label }: SpinnerProps) {
  return (
    <span role="status" className={styles.spinner}>
      <Icon name="busy" turning />
      {label}
    </span>
  );
}
