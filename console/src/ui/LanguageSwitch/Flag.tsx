import type { ReactNode } from "react";

import type { Language } from "#i18n";

import styles from "./Flag.module.css";

/** Each in a box of 45 by 30, with the colours of its country, which no theme changes. */
const flags: Record<Language, ReactNode> = {
  en: (
    <>
      <path fill="#012169" d="M0 0h45v30H0z" />
      <path stroke="#fff" strokeWidth="6" d="M0 0l45 30M45 0L0 30" />
      <path
        fill="#c8102e"
        d="M22.5 15L45 30v-2.4L26.1 15zM22.5 15L0 30h3.6l18.9-12.6zM22.5 15L0 0v2.4L18.9 15zM22.5 15L45 0h-3.6L22.5 12.6z"
      />
      <path stroke="#fff" strokeWidth="10" d="M22.5 0v30M0 15h45" />
      <path stroke="#c8102e" strokeWidth="6" d="M22.5 0v30M0 15h45" />
    </>
  ),
  es: (
    <>
      <path fill="#aa151b" d="M0 0h45v30H0z" />
      <path fill="#f1bf00" d="M0 7.5h45v15H0z" />
    </>
  ),
};

/** The flag by which a language is found. Its name is said beside it, or by what has it inside. */
export function Flag({ of }: { of: Language }) {
  return (
    <svg aria-hidden viewBox="0 0 45 30" className={styles.flag}>
      {flags[of]}
    </svg>
  );
}
