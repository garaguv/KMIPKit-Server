import { classes } from "../classes";
import { Icon, type IconName } from "../Icon/Icon";
import styles from "./Button.module.css";

export interface ButtonProps {
  /** What it does, with a verb: "Refresh", "Sign out". */
  label: string;
  onPress?: (() => void) | undefined;
  /**
   * `accent` is the main action, one in each view; `danger` destroys or opens something; `quiet` has no box, for what
   * is seldom pressed.
   */
  tone?: "neutral" | "accent" | "quiet" | "danger" | undefined;
  size?: "small" | "medium" | undefined;
  icon?: IconName | undefined;
  /** What it does is being done: it keeps the focus and does nothing when it is pressed. */
  busy?: boolean | undefined;
  /** What it does was just done: a check in the place of its icon. The screen says for how long, and in words with a toast. */
  done?: boolean | undefined;
  disabled?: boolean | undefined;
  /** It sends the form it is in. Form has its own: this is for the components of ui/. */
  submit?: boolean | undefined;
  /** The id of the menu that it shows and hides. Menu has its own: this is for the components of ui/. */
  opens?: string | undefined;
  /** Whether what it shows and hides, just after it, is shown. */
  expanded?: boolean | undefined;
}

/** Does something here. What goes to another screen is a Link. */
export function Button({
  label,
  onPress,
  tone = "neutral",
  size = "medium",
  icon,
  busy = false,
  done = false,
  disabled = false,
  submit = false,
  opens,
  expanded,
}: ButtonProps) {
  const drawn = busy ? "busy" : done ? "check" : icon;
  return (
    <button
      type={submit ? "submit" : "button"}
      className={classes(styles.button, styles[tone], styles[size])}
      disabled={disabled}
      aria-disabled={busy || undefined}
      aria-haspopup={opens === undefined ? undefined : "menu"}
      aria-expanded={expanded}
      popoverTarget={opens}
      onClick={(event) => {
        if (busy) event.preventDefault();
        else onPress?.();
      }}
    >
      {drawn !== undefined && <Icon name={drawn} turning={busy} />}
      {label}
    </button>
  );
}
