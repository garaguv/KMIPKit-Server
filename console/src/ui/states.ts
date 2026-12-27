import type { IconName } from "./Icon/Icon";
import type { StateTone } from "./vocabulary";

/** The icon of each state. Its word is in the texts: a colour alone tells nothing to whoever does not see it. */
export const stateIcons: Record<StateTone, IconName> = {
  neutral: "circle",
  success: "success",
  warning: "warning",
  danger: "danger",
  info: "info",
};
