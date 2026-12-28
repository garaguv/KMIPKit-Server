// src/ui/Example/Example.tsx breaks nothing
import { Link as RouterLink } from "react-router";

import { Icon } from "../Icon/Icon";
import styles from "./Example.module.css";

export function Example({ label }: { label: string }) {
  return (
    <RouterLink to="/" className={styles.example}>
      <Icon name="check" />
      <span>{label}</span>
    </RouterLink>
  );
}
