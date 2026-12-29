import {
  Fragment,
  type KeyboardEvent,
  type ReactElement,
  type ToggleEvent,
  useId,
  useRef,
} from "react";

import { Button } from "../Button/Button";
import { classes } from "../classes";
import { Icon, type IconName } from "../Icon/Icon";
import { IconButton } from "../IconButton/IconButton";
import { place } from "../popover";
import styles from "./Menu.module.css";

export type MenuItem = {
  /** What it does, with a verb. No two of a menu are the same. */
  label: string;
  /** Or a small drawing that is no icon: the flag of a language. */
  icon?: IconName | ReactElement | undefined;
  /** Whether it is the one chosen, in a menu of which one is always. Nothing where each does something. */
  chosen?: boolean | undefined;
  /** The title over it and over those that follow with the same: "Use it". */
  group?: string | undefined;
  /** What has to be known of it before it is pressed. */
  hint?: string | undefined;
} & (
  | {
      onPress: () => void;
      /** `danger` destroys or opens something: a ConfirmDialog asks before it is done. */
      tone?: "neutral" | "danger" | undefined;
      why?: undefined;
    }
  | {
      /** Why it cannot be done now, and what to do for it. It is read there, and pressing it does nothing. */
      why: string;
      onPress?: undefined;
      tone?: undefined;
    }
);

export interface MenuProps {
  /** What the actions are of: "Actions", and in a row "Actions of payroll 2026". */
  label: string;
  /** What makes no sense now, or is not for who is here, is left out. What one would look for has its `why`. */
  items: readonly MenuItem[];
  /** Three points and no text: for a row, where there is no room. */
  iconOnly?: boolean | undefined;
  /** What its button has in the place of the three points: what is chosen in it now. */
  mark?: ReactElement | undefined;
  /** What it is of is itself the button, as a filter that is applied: `off` is that it does not count now. */
  chip?: "on" | "off" | undefined;
}

/** Several actions under one button. One or two are a Button each. */
export function Menu({ label, items, iconOnly = false, mark, chip }: MenuProps) {
  const id = useId();
  const around = useRef<HTMLSpanElement>(null);
  const menu = useRef<HTMLDivElement>(null);
  const close = () => {
    // The focus goes back to the button.
    menu.current?.togglePopover(false);
  };
  const all = () =>
    Array.from(menu.current?.querySelectorAll<HTMLElement>("[role^=menuitem]") ?? []);

  function onToggle({ currentTarget, newState }: ToggleEvent<HTMLDivElement>) {
    if (newState !== "open" || around.current === null) return;
    place(currentTarget, around.current);
    const items = all();
    const chosen = items.find((it) => it.ariaChecked === "true");
    (chosen ?? items[0])?.focus({ preventScroll: true });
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
      {chip !== undefined ? (
        <button
          type="button"
          aria-haspopup="menu"
          popoverTarget={id}
          className={classes(styles.chip, chip === "off" && styles.off)}
        >
          {label}
          <Icon name="chevron-down" />
        </button>
      ) : iconOnly || mark !== undefined ? (
        <IconButton icon={mark ?? "more"} label={label} size="small" opens={id} />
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
        {items.map(
          (
            { label: action, onPress, icon, tone = "neutral", why, chosen, group, hint = why },
            at,
          ) => (
            <Fragment key={action}>
              {group !== undefined && group !== items[at - 1]?.group && (
                <div role="presentation" className={styles.group}>
                  {group}
                </div>
              )}
              <button
                type="button"
                role={chosen === undefined ? "menuitem" : "menuitemradio"}
                aria-checked={chosen}
                tabIndex={-1}
                aria-disabled={why === undefined ? undefined : true}
                aria-labelledby={hint === undefined ? undefined : `${id}what${at}`}
                aria-describedby={hint === undefined ? undefined : `${id}why${at}`}
                className={classes(styles.item, styles[tone])}
                onClick={() => {
                  if (onPress === undefined) return;
                  close();
                  onPress();
                }}
              >
                {typeof icon === "string" ? <Icon name={icon} /> : icon}
                {hint === undefined ? (
                  action
                ) : (
                  <span className={styles.refused}>
                    <span id={`${id}what${at}`}>{action}</span>
                    <span id={`${id}why${at}`} className={styles.why}>
                      {hint}
                    </span>
                  </span>
                )}
                {chosen === true && (
                  <span className={styles.chosen}>
                    <Icon name="check" />
                  </span>
                )}
              </button>
            </Fragment>
          ),
        )}
      </div>
    </span>
  );
}
