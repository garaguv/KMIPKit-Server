import type { IconName } from "./Icon/Icon";
import type { StateTone } from "./vocabulary";

/** The icon and the word of each state: a colour alone tells nothing to whoever does not see it. */
export const states: Record<StateTone, { icon: IconName; word: string }> = {
  neutral: { icon: "circle", word: "Note" },
  success: { icon: "success", word: "Success" },
  warning: { icon: "warning", word: "Warning" },
  danger: { icon: "danger", word: "Error" },
  info: { icon: "info", word: "Information" },
};
