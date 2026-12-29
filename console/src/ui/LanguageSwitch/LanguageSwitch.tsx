import { language, languages, useLanguage } from "#i18n";

import { Menu } from "../Menu/Menu";
import { SegmentedControl } from "../SegmentedControl/SegmentedControl";
import { useTexts } from "../texts";
import { Flag } from "./Flag";

export interface LanguageSwitchProps {
  /** A button alone, with the flag of the present one, that opens the list. */
  compact?: boolean | undefined;
}

/** The language of the page. Each is called by its own name, for whoever does not read the present one. */
export function LanguageSwitch({ compact = false }: LanguageSwitchProps) {
  const t = useTexts();
  const now = useLanguage();
  if (compact) {
    return (
      <Menu
        label={t.languageNow(languages.find(({ value }) => value === now)?.label ?? now)}
        mark={<Flag of={now} />}
        items={languages.map(({ value, label }) => ({
          label,
          icon: <Flag of={value} />,
          chosen: value === now,
          onPress: () => {
            language.choose(value);
          },
        }))}
      />
    );
  }
  return (
    <SegmentedControl
      label={t.language}
      options={languages.map((it) => ({ ...it, mark: <Flag of={it.value} /> }))}
      value={now}
      onChange={language.choose}
    />
  );
}
