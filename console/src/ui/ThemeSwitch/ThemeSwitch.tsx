import { useSyncExternalStore } from "react";

import { Select } from "../Select/Select";
import { useTexts } from "../texts";
import { theme } from "./theme";

/** Light, dark, or what the system says. */
export function ThemeSwitch() {
  const t = useTexts();
  return (
    <Select
      label={t.themes.theme}
      labelHidden
      options={[
        { value: "system", label: t.themes.system },
        { value: "light", label: t.themes.light },
        { value: "dark", label: t.themes.dark },
      ]}
      value={useSyncExternalStore(theme.subscribe, theme.now)}
      onChange={theme.choose}
    />
  );
}
