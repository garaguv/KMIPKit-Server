import { type KeyboardEvent, useEffect, useId, useRef, useState } from "react";
import { Link as RouterLink, useNavigate } from "react-router";

import { hasWords } from "#lib/bare";
import type { ConsolePath } from "#lib/path";

import { classes } from "../classes";
import { Modal } from "../Dialog/Modal";
import field from "../Field/Field.module.css";
import { Icon, type IconName } from "../Icon/Icon";
import { IconButton } from "../IconButton/IconButton";
import { useTexts } from "../texts";
import { VisuallyHidden } from "../VisuallyHidden";
import styles from "./Jump.module.css";

export interface JumpPlace {
  label: string;
  icon: IconName;
  to: ConsolePath;
  /** What it is of, quiet beside it, and looked for too. */
  group?: string | undefined;
}

export interface JumpProps {
  /** What may be written, in a line. */
  hint: string;
  /** Those that are found by their name, in their order. */
  places: readonly JumpPlace[];
  /** Where what is written may take besides, as it is: an object with that identifier. It asks the server for nothing. */
  otherwise?: ((text: string) => readonly JumpPlace[]) | undefined;
}

/** What it leaves with the address: that the page is to be gone on from its beginning, though the screen is the same. */
const jumped = { jumped: true };
export const hasJumped = (state: unknown) =>
  typeof state === "object" && state !== null && "jumped" in state;

/** What is being written in, where a `/` is a letter. */
const isWritten = (target: EventTarget | null) =>
  target instanceof Element && target.closest("input, textarea, select") !== null;

/**
 * Goes to a screen, or to a thing, by its name: with its button, with Ctrl+K, and with `/` where nobody is writing. What
 * is found are links: Tab and the arrows go through them, and Enter in the box follows the first.
 */
export function Jump({ hint, places, otherwise }: JumpProps) {
  const t = useTexts();
  const id = useId();
  const navigate = useNavigate();
  const inside = useRef<HTMLFormElement>(null);
  const [open, setOpen] = useState(false);
  const [text, setText] = useState("");
  const close = () => {
    setOpen(false);
  };
  const show = () => {
    setText("");
    setOpen(true);
  };

  useEffect(() => {
    const onKey = (event: globalThis.KeyboardEvent) => {
      const { key, ctrlKey, metaKey, altKey, shiftKey } = event;
      const withK = key.toLowerCase() === "k" && (ctrlKey || metaKey) && !altKey && !shiftKey;
      const slash = key === "/" && !ctrlKey && !metaKey && !altKey && !isWritten(event.target);
      if (!withK && !slash) return;
      // Not to the box of the browser, though a dialog is open and nothing comes of it.
      event.preventDefault();
      if (document.querySelector("dialog[open]") !== null) return;
      setText("");
      setOpen(true);
    };
    window.addEventListener("keydown", onKey);
    return () => {
      window.removeEventListener("keydown", onKey);
    };
  }, []);

  const asked = text.trim();
  const found = [
    ...places.filter(({ label, group = "" }) => hasWords(`${label} ${group}`, asked)),
    ...(asked === "" ? [] : (otherwise?.(asked) ?? [])),
  ];
  const [first] = found;

  function onKeyDown(event: KeyboardEvent) {
    const all = Array.from(inside.current?.querySelectorAll<HTMLElement>("input, a") ?? []);
    const at = all.findIndex((it) => it === document.activeElement);
    const next = { ArrowDown: at + 1, ArrowUp: at - 1 }[event.key];
    if (next === undefined) return;
    event.preventDefault();
    all.at(next % all.length)?.focus();
  }

  return (
    <>
      <button
        type="button"
        aria-haspopup="dialog"
        aria-keyshortcuts="Control+K Meta+K /"
        title={t.jump.label}
        className={styles.button}
        onClick={show}
      >
        <Icon name="search" />
        <span className={styles.label}>{t.jump.label}</span>
        <kbd aria-hidden className={styles.keys}>
          {t.jump.keys}
        </kbd>
      </button>
      <Modal open={open} onClose={close} place="top" aria-label={t.jump.label}>
        <form
          ref={inside}
          className={styles.inside}
          onSubmit={(event) => {
            event.preventDefault();
            if (first === undefined) return;
            close();
            void navigate(first.to, { state: jumped });
          }}
        >
          <div className={field.line}>
            <input
              type="search"
              aria-label={t.jump.label}
              aria-describedby={`${id}hint`}
              autoComplete="off"
              autoCapitalize="none"
              spellCheck={false}
              className={classes(field.box, styles.box)}
              value={text}
              onChange={(event) => {
                setText(event.target.value);
              }}
              onKeyDown={onKeyDown}
            />
            <IconButton icon="close" label={t.close} onPress={close} />
          </div>
          <p id={`${id}hint`} className={field.hint}>
            {hint}
          </p>
          <VisuallyHidden>
            <span role="status">
              {asked !== "" && (first === undefined ? t.jump.none : t.jump.first(first.label))}
            </span>
          </VisuallyHidden>
          {first === undefined ? (
            <p aria-hidden>{t.jump.none}</p>
          ) : (
            <ul className={styles.list}>
              {found.map(({ label, icon, to, group }) => (
                <li key={to}>
                  <RouterLink
                    to={to}
                    state={jumped}
                    className={styles.place ?? ""}
                    onClick={close}
                    onKeyDown={onKeyDown}
                  >
                    <Icon name={icon} />
                    <span className={styles.name}>{label}</span>
                    {group !== undefined && <span className={styles.group}>{group}</span>}
                  </RouterLink>
                </li>
              ))}
            </ul>
          )}
        </form>
      </Modal>
    </>
  );
}
