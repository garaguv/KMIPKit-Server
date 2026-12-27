import { type KeyboardEvent, type ToggleEvent, useId, useRef } from "react";

import { Button } from "../Button/Button";
import { classes } from "../classes";
import { Icon, type IconName } from "../Icon/Icon";
import { IconButton } from "../IconButton/IconButton";
import { place } from "../popover";
import styles from "./Menu.module.css";

export interface MenuItem {
  /** What it does, with a verb. No two of a menu are the same. */
  label: string;
  onPress: () => void;
  icon?: IconName | undefined;
  /** `danger` destroys or opens something: a ConfirmDialog asks before it is done. */
  tone?: "neutral" | "danger" | undefined;
}

export interface MenuProps {
  /** What the actions are of: "Actions", and in a row "Actions of payroll 2026". */
  label: string;
  /** What cannot be done now, or by who is here, is left out. */
  items: readonly MenuItem[];
  /** Three points and no text: for a row, where there is no room. */
  iconOnly?: boolean | undefined;
}

/** Several actions under one button. One or two are a Button each. */
export function Menu({ label, items, iconOnly = false }: MenuProps) {
  const id = useId();
  const around = useRef<HTMLSpanElement>(null);
  const menu = useRef<HTMLDivElement>(null);
  const close = () => {
    // The focus goes back to the button.
    menu.current?.togglePopover(false);
  };
  const all = () =>
    Array.from(menu.current?.querySelectorAll<HTMLElement>("[role=menuitem]") ?? []);

  function onToggle({ currentTarget, newState }: ToggleEvent<HTMLDivElement>) {
    if (newState !== "open" || around.current === null) return;
    place(currentTarget, around.current);
    all()[0]?.focus({ preventScroll: true });
    // It does not go with the page.
    window.addEventListener("scroll", close, { capture: true, once: true });
  }

  function onKeyDown(event: KeyboardEvent) {
    // Tab goes on from the button.
    if (event.key === "Tab") close();
    const items = all();
    const at = items.findIndex((item) => item === document.activeElement);
    const next = { ArrowDown: at + 1, ArrowUp: at - 1, Home: 0, End: -1 }[event.key];
    if (next === undefined) return;
    event.preventDefault();
    items.at(next % items.length)?.focus();
  }

  return (
    <span ref={around} className={styles.around}>
      {iconOnly ? (
        <IconButton icon="more" label={label} size="small" opens={id} />
      ) : (
        <Button icon="chevron-down" label={label} opens={id} />
      )}
      <div
        ref={menu}
        id={id}
        role="menu"
        aria-label={label}
        tabIndex={-1}
        popover="auto"
        className={styles.menu}
        // Before it is seen, and again when it has a size.
        onBeforeToggle={({ currentTarget }) => {
          if (around.current !== null) place(currentTarget, around.current);
        }}
        onToggle={onToggle}
        onKeyDown={onKeyDown}
      >
        {items.map(({ label: action, onPress, icon, tone = "neutral" }) => (
          <button
            key={action}
            type="button"
            role="menuitem"
            tabIndex={-1}
            className={classes(styles.item, styles[tone])}
            onClick={() => {
              close();
              onPress();
            }}
          >
            {icon !== undefined && <Icon name={icon} />}
            {action}
          </button>
        ))}
      </div>
    </span>
  );
}
