import { useId } from "react";

import { useErrorsIn } from "../Form/findings";
import { Icon } from "../Icon/Icon";
import styles from "./Field.module.css";

export interface UnderOptions {
  hint: string | undefined;
  error: string | undefined;
  /** The place whose errors the server says here. */
  path: string | undefined;
  /** The things inside have a place of their own, and what is said of them is there. */
  onlyHere?: boolean;
}

/** The hint of a control and what is wrong with it, and the ids that tie them to it. */
export function useUnder({ hint, error, path, onlyHere = false }: UnderOptions) {
  const id = useId();
  const said = useErrorsIn(path).filter((it) => !onlyHere || it.path === path);
  const invalid = error !== undefined || said.length > 0;
  const hintId = `${id}hint`;
  const errorId = `${id}error`;
  const ids = [hint !== undefined && hintId, invalid && errorId].filter(Boolean).join(" ");
  return {
    invalid,
    describedBy: ids === "" ? undefined : ids,
    under: (
      <>
        {hint !== undefined && (
          <p id={hintId} className={styles.hint}>
            {hint}
          </p>
        )}
        {invalid && (
          <ul id={errorId} className={styles.errors}>
            {error !== undefined && (
              <li className={styles.error}>
                <Icon name="danger" />
                {error}
              </li>
            )}
            {said.map(({ path: at, why }) => (
              <li key={`${at ?? ""} ${why}`} className={styles.error} lang="en">
                <Icon name="danger" />
                {/* The part of it that is wrong, when it is not the whole: `[3]`. */}
                {at === path ? why : `${at?.slice(path?.length) ?? ""}: ${why}`}
              </li>
            ))}
          </ul>
        )}
      </>
    ),
  };
}
