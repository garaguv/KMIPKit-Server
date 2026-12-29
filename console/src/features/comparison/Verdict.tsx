import type { Schemas } from "#api";
import { useFormats } from "#i18n";
import { Alert, Inline, Link, Moment, Stack, StatList, Text } from "#ui";

import { useTexts } from "./texts";

type Found = Schemas["Compared"];

export function verdictOf({ gone, back, different, unknown }: Found) {
  if (gone + back + different > 0) return "differ";
  return unknown > 0 ? "onlyUnknown" : "agree";
}

const tones = { agree: "success", differ: "warning", onlyUnknown: "info" } as const;

/** Whether the catalogue and the backend agree, by which comparison, and how many of each if they do not. */
export function Verdict({
  found,
  at,
  who,
}: {
  found: Found;
  at: string;
  /** Who asked for it here. Without it, the server did it by itself. */
  who: string | undefined;
}) {
  const t = useTexts();
  const { number } = useFormats();
  const { gone, back, different, unknown, changing, listed, objects } = found;
  const verdict = verdictOf(found);
  return (
    <Stack gap="huge">
      <Alert lead tone={tones[verdict]} title={t.verdict[verdict]} announce={who !== undefined}>
        <Stack gap="tiny">
          <Text>{t.counted(objects, listed)}</Text>
          <Inline>
            <Text inline>{who === undefined ? t.last.byItself : t.run.by(who)}</Text>
            <Moment at={at} />
          </Inline>
        </Stack>
      </Alert>
      {(verdict !== "agree" || changing > 0) && (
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
            {
              label: t.kinds.changing.title,
              value: number(changing),
              hint: t.kinds.changing.short,
            },
          ]}
        />
      )}
    </Stack>
  );
}
