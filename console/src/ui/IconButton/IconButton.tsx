import { classes } from "../classes";
import { Icon, type IconName } from "../Icon/Icon";
import styles from "./IconButton.module.css";

export interface IconButtonProps {
  icon: IconName;
  /** What it does, with a verb. It is not drawn: a screen reader says it, and the mouse shows it. */
  label: string;
  onPress?: (() => void) | undefined;
  size?: "small" | "medium" | undefined;
  disabled?: boolean | undefined;
  /** The id of the menu that it shows and hides. Menu has its own: this is for the components of ui/. */
  opens?: string | undefined;
}

/** A Button with an icon and no text, where there is no room and the icon is known: close, menu, copy. */
export function IconButton({
  icon,
  label,
  onPress,
  size = "medium",
  disabled = false,
  opens,
}: IconButtonProps) {
  return (
    <button
      type="button"
      className={classes(styles.button, styles[size])}
      aria-label={label}
      title={label}
      disabled={disabled}
      aria-haspopup={opens === undefined ? undefined : "menu"}
      popoverTarget={opens}
      onClick={onPress}
    >
      <Icon name={icon} />
    </button>
  );
}
