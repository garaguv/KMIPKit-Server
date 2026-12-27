import { useState } from "react";

import { Select } from "../Select/Select";
import { chooseTheme, storedTheme, themes } from "./theme";

/** Light, dark, or what the system says. */
export function ThemeSwitch() {
  const [theme, setTheme] = useState(storedTheme);
  return (
    <Select
      label="Theme"
      labelHidden
      options={themes}
      value={theme}
      onChange={(chosen) => {
        chooseTheme(chosen);
        setTheme(chosen);
      }}
    />
  );
}
