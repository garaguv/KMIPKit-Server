import type { Schemas } from "#api";
import { useFormats } from "#i18n";
import { Alert, Link, StatList, Stack, Text } from "#ui";

import { useTexts } from "./texts";

/** What a comparison found, as an answer first and then in numbers. */
export function Counts({ found, announce }: { found: Schemas["Compared"]; announce?: boolean }) {
  const t = useTexts();
  const { number } = useFormats();
  const { gone, back, different, unknown, changing, listed, objects } = found;
  const wrong = gone + back + different;
  const verdict = wrong > 0 ? "differ" : unknown > 0 ? "onlyUnknown" : "agree";
  const tones = { agree: "success", differ: "warning", onlyUnknown: "info" } as const;
  return (
    <Stack gap="medium">
      <Alert tone={tones[verdict]} title={t.verdict[verdict]} announce={announce}>
        <Text>{t.counted(objects, listed)}</Text>
      </Alert>
      <StatList
        items={[
          {
            label: t.kinds.gone.title,
            value: gone === 0 ? "0" : <Link to="/objects?key_gone=true">{number(gone)}</Link>,
            hint: t.kinds.gone.short,
            tone: gone === 0 ? undefined : "danger",
          },
          {
            label: t.kinds.different.title,
            value: number(different),
            hint: t.kinds.different.short,
            tone: different === 0 ? undefined : "warning",
          },
          {
            label: t.kinds.unknown.title,
            value: listed === null ? t.unknown.notKnown : number(unknown),
            hint: listed === null ? t.unknown.notListed : t.kinds.unknown.short,
            tone: unknown === 0 ? undefined : "info",
          },
          {
            label: t.kinds.back.title,
            value: number(back),
            hint: t.kinds.back.short,
            tone: back === 0 ? undefined : "info",
          },
          { label: t.kinds.changing.title, value: number(changing), hint: t.kinds.changing.short },
        ]}
      />
    </Stack>
  );
}
