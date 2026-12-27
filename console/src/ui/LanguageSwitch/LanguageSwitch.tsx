import { language, languages, useLanguage } from "#i18n";

import { Select } from "../Select/Select";
import { useTexts } from "../texts";

/** The language of the page. Each is called by its own name, for whoever does not read the present one. */
export function LanguageSwitch() {
  const t = useTexts();
  return (
    <Select
      label={t.language}
      labelHidden
      options={languages}
      value={useLanguage()}
      onChange={language.choose}
    />
  );
}
