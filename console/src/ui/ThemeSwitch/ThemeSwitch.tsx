import { useSyncExternalStore } from "react";

import { Icon } from "../Icon/Icon";
import { IconButton } from "../IconButton/IconButton";
import { SegmentedControl } from "../SegmentedControl/SegmentedControl";
import { useTexts } from "../texts";
import { theme, turnTheme, useSeenTheme } from "./theme";

export interface ThemeSwitchProps {
  /** A button alone, with a sun or a moon, that goes from light to dark and back. */
  compact?: boolean | undefined;
}

/** Light, dark, or what the system says. */
export function ThemeSwitch({ compact = false }: ThemeSwitchProps) {
  const t = useTexts();
  const chosen = useSyncExternalStore(theme.subscribe, theme.now);
  const seen = useSeenTheme();
  if (compact) {
    return (
      <IconButton
        icon={seen === "dark" ? "moon" : "sun"}
        label={t.themes.change[seen]}
        size="small"
        onPress={turnTheme}
      />
    );
  }
  return (
    <SegmentedControl
      label={t.themes.theme}
      options={[
        { value: "light", label: t.themes.light, mark: <Icon name="sun" /> },
        { value: "dark", label: t.themes.dark, mark: <Icon name="moon" /> },
        { value: "system", label: t.themes.system, mark: <Icon name="screen" /> },
      ]}
      value={chosen}
      onChange={theme.choose}
    />
  );
}
